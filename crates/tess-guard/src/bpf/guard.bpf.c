// SPDX-License-Identifier: GPL-2.0
// tess-guard: BPF-LSM policy that keeps the login passwords tess holds away from every process except
// tessd and the user's gnome-keyring-daemon, root included. Pinned in bpffs and self-protecting,
// so it lasts until reboot. All kernel pointer walks are direct BTF loads, which stay legal under
// lockdown=confidentiality.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define EPERM 1
#define ENOSYS 38
#define FMODE_WRITE 0x2
#define S_IFMT 00170000
#define S_IFCHR 0020000
#define S_IFBLK 0060000
#define BPF_FS_MAGIC 0xcafe4a11
#define PROT_EXEC 0x4
#define VM_EXEC 0x4
#define PTRACE_MODE_ATTACH 0x02
#define MAX_DEPTH 32
#define PR_SET_MM 35
#define PR_SET_MM_EXE_FILE 13
#define PR_SET_MM_MAP 14
#define SCSI_SEND_COMMAND 1
#define SG_IO 0x2285
#define CDROM_SEND_PACKET 0x5393
#define MMC_IOC_TYPE 0xb3
#define KDEV(major, minor) (((__u64)(major) << 20) | (minor))
#define SG_MAJOR 21
#define DM_CONTROL KDEV(10, 236)

char LICENSE[] SEC("license") = "GPL";

struct guard_config {
	__u64 armed;
	__u64 tpm_rdev[2];
	__u64 tessd_dev, tessd_ino;
	__u64 keyring_dev, keyring_ino;
	__u64 usr_dev, usr_ino;
	__u64 state_dev, state_ino;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct guard_config);
} guard_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 16);
	__type(key, __u32);
	__type(value, __u64);
} denials SEC(".maps");

enum { D_TPM, D_PTRACE, D_KILL, D_BPF, D_BPFFS, D_BINARY, D_KEXEC, D_USR, D_EXEC_MAP, D_TRACED_EXEC,
       D_BDEV, D_STATE };

enum { NOT_PROTECTED, TESSD, KEYRING };

static __always_inline struct guard_config *armed_config(void)
{
	__u32 k = 0;
	struct guard_config *c = bpf_map_lookup_elem(&guard_cfg, &k);
	return (c && c->armed) ? c : 0;
}

static __always_inline int denied(__u32 what)
{
	__u64 *n = bpf_map_lookup_elem(&denials, &what);
	if (n)
		__sync_fetch_and_add(n, 1);
	return -EPERM;
}

static __always_inline bool same(struct inode *ino, __u64 dev, __u64 nr)
{
	return ino && ino->i_ino == nr && ino->i_sb->s_dev == dev;
}

static __always_inline int inode_kind(struct inode *ino, struct guard_config *c)
{
	if (same(ino, c->tessd_dev, c->tessd_ino))
		return TESSD;
	if (c->keyring_ino && same(ino, c->keyring_dev, c->keyring_ino))
		return KEYRING;
	return NOT_PROTECTED;
}

static __always_inline int task_kind(struct task_struct *t, struct guard_config *c)
{
	struct mm_struct *mm = t->mm;
	if (!mm || !mm->exe_file)
		return NOT_PROTECTED;
	return inode_kind(mm->exe_file->f_inode, c);
}

static __always_inline int current_kind(struct guard_config *c)
{
	return task_kind(bpf_get_current_task_btf(), c);
}

static __always_inline bool current_is_init(void)
{
	return (bpf_get_current_pid_tgid() >> 32) == 1;
}

enum { OUTSIDE, INSIDE, DETACHED };

// Where `d` lies relative to the tree rooted at the given directory inode. Walks d_parent, which stops
// at the root of the filesystem the dentry lives on, so a file on another mount (tmpfs, memfd, a
// filesystem mounted over part of /usr) never counts as inside /usr. A file opened by handle can be
// detached: its walk ends before that root, and it could be anywhere.
static __always_inline int place(struct dentry *d, __u64 dev, __u64 ino)
{
	if (!d || d->d_sb->s_dev != dev)
		return OUTSIDE;
	for (int i = 0; i < MAX_DEPTH && d; i++) {
		if (same(d->d_inode, dev, ino))
			return INSIDE;
		struct dentry *parent = d->d_parent;
		if (parent == d)
			return d == d->d_sb->s_root ? OUTSIDE : DETACHED;
		d = parent;
	}
	// Deeper than anything in the protected trees, where nothing can be added.
	return OUTSIDE;
}

static __always_inline bool in_usr(struct dentry *d, struct guard_config *c)
{
	return place(d, c->usr_dev, c->usr_ino) == INSIDE;
}

static __always_inline bool maybe_in_usr(struct dentry *d, struct guard_config *c)
{
	return place(d, c->usr_dev, c->usr_ino) != OUTSIDE;
}

static __always_inline bool maybe_in_state(struct dentry *d, struct guard_config *c)
{
	return place(d, c->state_dev, c->state_ino) != OUTSIDE;
}

// Commands that reach a disk without going through its block device, so also with a descriptor that was
// opened for reading: SCSI, CD-ROM packets (which any SCSI disk takes), eMMC and NVMe.
static __always_inline bool raw_disk_command(struct inode *ino, unsigned int cmd)
{
	umode_t fmt = ino->i_mode & S_IFMT;
	unsigned int type = (cmd >> 8) & 0xff, nr = cmd & 0xff;
	if (fmt != S_IFCHR && fmt != S_IFBLK)
		return false;
	if (cmd == SG_IO)
		return true;
	if (cmd == SCSI_SEND_COMMAND)
		return fmt == S_IFBLK || ino->i_rdev >> 20 == SG_MAJOR;
	if (fmt == S_IFBLK && (cmd == CDROM_SEND_PACKET || type == MMC_IOC_TYPE))
		return true;
	return type == 'N' && (nr == 0x41 || nr == 0x42 || nr == 0x43 || nr == 0x47 || nr == 0x48 || nr == 0x49);
}

// Device mapper could put other content under a mounted file system. Its commands do not depend on how
// the control device was opened; the ones listed here only report.
static __always_inline bool changes_mapping(struct inode *ino, unsigned int cmd)
{
	if ((ino->i_mode & S_IFMT) != S_IFCHR || ino->i_rdev != DM_CONTROL)
		return false;
	switch (cmd & 0xff) {
	case 0: case 2: case 7: case 11: case 12: case 13: case 17:
		return false;
	}
	return true;
}

SEC("lsm/file_open")
int BPF_PROG(guard_file_open, struct file *file, int ret)
{
	struct guard_config *c = armed_config();
	if (ret || !c)
		return ret;
	struct inode *ino = file->f_inode;
	umode_t fmt = ino->i_mode & S_IFMT;
	bool write = file->f_mode & FMODE_WRITE;
	if (fmt == S_IFCHR && (ino->i_rdev == c->tpm_rdev[0] || ino->i_rdev == c->tpm_rdev[1]) &&
	    current_kind(c) != TESSD)
		return denied(D_TPM);
	// Any block device: the disk under a partition, or a new mapping onto it, holds the same bytes.
	// PID 1 needs them to shut down.
	if (write && !current_is_init() &&
	    (fmt == S_IFBLK || (fmt == S_IFCHR && ino->i_rdev >> 20 == SG_MAJOR)))
		return denied(D_BDEV);
	if (write && maybe_in_usr(file->f_path.dentry, c))
		return denied(D_USR);
	// systemd opens the top directory itself while it starts tessd.
	if (maybe_in_state(file->f_path.dentry, c) && !same(ino, c->state_dev, c->state_ino) &&
	    current_kind(c) != TESSD)
		return denied(D_STATE);
	return 0;
}

static __always_inline int guard_disk_command(struct file *file, unsigned int cmd, int ret)
{
	if (ret || !armed_config())
		return ret;
	if (raw_disk_command(file->f_inode, cmd))
		return denied(D_BDEV);
	if (changes_mapping(file->f_inode, cmd) && !current_is_init())
		return denied(D_BDEV);
	return 0;
}

SEC("lsm/file_ioctl")
int BPF_PROG(guard_ioctl, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
	return guard_disk_command(file, cmd, ret);
}

// The same from 32-bit programs.
SEC("lsm/file_ioctl_compat")
int BPF_PROG(guard_ioctl_compat, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
	return guard_disk_command(file, cmd, ret);
}

SEC("lsm/uring_cmd")
int BPF_PROG(guard_uring_cmd, struct io_uring_cmd *cmd, int ret)
{
	if (ret || !armed_config())
		return ret;
	umode_t fmt = cmd->file->f_inode->i_mode & S_IFMT;
	if ((fmt == S_IFCHR || fmt == S_IFBLK) && ((cmd->cmd_op >> 8) & 0xff) == 'N')
		return denied(D_BDEV);
	return 0;
}

// Who is tessd is decided by its executable, which a process could otherwise change for itself. The first
// program on a hook gets 0, and the kernel turns that into this hook's "not mine", -ENOSYS.
SEC("lsm/task_prctl")
int BPF_PROG(guard_prctl, int option, unsigned long arg2, unsigned long arg3, unsigned long arg4,
	     unsigned long arg5, int ret)
{
	if ((ret && ret != -ENOSYS) || !armed_config())
		return ret;
	if (option == PR_SET_MM && (arg2 == PR_SET_MM_EXE_FILE || arg2 == PR_SET_MM_MAP))
		return denied(D_EXEC_MAP);
	return ret;
}

// Running into a resource limit makes the kernel dump core without anyone sending a signal.
SEC("lsm/task_setrlimit")
int BPF_PROG(guard_setrlimit, struct task_struct *p, unsigned int resource, struct rlimit *limit, int ret)
{
	struct guard_config *c = armed_config();
	if (ret || !c)
		return ret;
	if (task_kind(p, c) != NOT_PROTECTED && p->tgid != bpf_get_current_pid_tgid() >> 32)
		return denied(D_KILL);
	return 0;
}

// Attach-mode access covers PTRACE_ATTACH, /proc/<pid>/mem, process_vm_readv/writev and
// pidfd_getfd. Read-mode access (e.g. /proc/<pid>/exe, status) stays allowed: tessd's helper uses
// it to identify the gnome-keyring-daemon it talks to.
SEC("lsm/ptrace_access_check")
int BPF_PROG(guard_ptrace, struct task_struct *child, unsigned int mode, int ret)
{
	struct guard_config *c = armed_config();
	if (ret || !c || !(mode & PTRACE_MODE_ATTACH))
		return ret;
	if (task_kind(child, c) != NOT_PROTECTED || child->tgid == 1)
		return denied(D_PTRACE);
	return 0;
}

// A process already being traced must not become a protected one.
SEC("lsm/bprm_check_security")
int BPF_PROG(guard_exec, struct linux_binprm *bprm, int ret)
{
	struct guard_config *c = armed_config();
	if (ret || !c)
		return ret;
	struct task_struct *t = bpf_get_current_task_btf();
	if (t->ptrace && inode_kind(bprm->file->f_inode, c) != NOT_PROTECTED)
		return denied(D_TRACED_EXEC);
	return 0;
}

static __always_inline bool core_signal(int sig)
{
	switch (sig) {
	case 3: case 4: case 5: case 6: case 7: case 8: case 11: case 24: case 25: case 31:
		return true;
	}
	return false;
}

static __always_inline int guard_signal(struct task_struct *p, int sig, bool from_init)
{
	struct guard_config *c = armed_config();
	if (!c)
		return 0;
	int kind = task_kind(p, c);
	if (kind == NOT_PROTECTED)
		return 0;
	// A core dump of either process would contain the login password.
	if (core_signal(sig))
		return denied(D_KILL);
	if (kind == TESSD && !from_init)
		return denied(D_KILL);
	return 0;
}

SEC("lsm/task_kill")
int BPF_PROG(guard_kill, struct task_struct *p, struct kernel_siginfo *info, int sig,
	     const struct cred *cred, int ret)
{
	if (ret || sig == 0)
		return ret;
	return guard_signal(p, sig, current_is_init());
}

// Signals a file sends when it becomes ready (F_SETOWN, F_SETSIG). Runs in whatever process is current.
SEC("lsm/file_send_sigiotask")
int BPF_PROG(guard_sigio, struct task_struct *p, struct fown_struct *fown, int sig, int ret)
{
	return ret ? ret : guard_signal(p, sig, false);
}

// Protected processes may only execute code that lives in the immutable /usr tree: no
// LD_PRELOAD of a library elsewhere, no memfd or anonymous executable memory.
SEC("lsm/mmap_file")
int BPF_PROG(guard_mmap, struct file *file, unsigned long reqprot, unsigned long prot,
	     unsigned long flags, int ret)
{
	struct guard_config *c = armed_config();
	if (ret || !c || !(prot & PROT_EXEC) || current_kind(c) == NOT_PROTECTED)
		return ret;
	if (!file || !in_usr(file->f_path.dentry, c))
		return denied(D_EXEC_MAP);
	return 0;
}

SEC("lsm/file_mprotect")
int BPF_PROG(guard_mprotect, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot,
	     int ret)
{
	struct guard_config *c = armed_config();
	if (ret || !c || !(prot & PROT_EXEC) || (vma->vm_flags & VM_EXEC) ||
	    current_kind(c) == NOT_PROTECTED)
		return ret;
	struct file *f = vma->vm_file;
	if (!f || !in_usr(f->f_path.dentry, c))
		return denied(D_EXEC_MAP);
	return 0;
}

SEC("lsm/bpf")
int BPF_PROG(guard_bpf, int cmd)
{
	if (!armed_config() || current_is_init())
		return 0;
	return denied(D_BPF);
}

static __always_inline int guard_dentry_change(struct dentry *d, struct guard_config *c)
{
	if (d->d_sb->s_magic == BPF_FS_MAGIC)
		return denied(D_BPFFS);
	if (maybe_in_usr(d, c))
		return denied(D_USR);
	if (maybe_in_state(d, c) && current_kind(c) != TESSD)
		return denied(D_STATE);
	return 0;
}

SEC("lsm/inode_unlink")
int BPF_PROG(guard_unlink, struct inode *dir, struct dentry *dentry, int ret)
{
	struct guard_config *c = armed_config();
	return (ret || !c) ? ret : guard_dentry_change(dentry, c);
}

SEC("lsm/inode_rmdir")
int BPF_PROG(guard_rmdir, struct inode *dir, struct dentry *dentry, int ret)
{
	struct guard_config *c = armed_config();
	return (ret || !c) ? ret : guard_dentry_change(dentry, c);
}

SEC("lsm/inode_create")
int BPF_PROG(guard_create, struct inode *dir, struct dentry *dentry, umode_t mode, int ret)
{
	struct guard_config *c = armed_config();
	return (ret || !c) ? ret : guard_dentry_change(dentry, c);
}

SEC("lsm/inode_mkdir")
int BPF_PROG(guard_mkdir, struct inode *dir, struct dentry *dentry, umode_t mode, int ret)
{
	struct guard_config *c = armed_config();
	return (ret || !c) ? ret : guard_dentry_change(dentry, c);
}

SEC("lsm/inode_symlink")
int BPF_PROG(guard_symlink, struct inode *dir, struct dentry *dentry, const char *old, int ret)
{
	struct guard_config *c = armed_config();
	return (ret || !c) ? ret : guard_dentry_change(dentry, c);
}

SEC("lsm/inode_link")
int BPF_PROG(guard_link, struct dentry *old, struct inode *dir, struct dentry *new_dentry, int ret)
{
	struct guard_config *c = armed_config();
	if (ret || !c)
		return ret;
	int r = guard_dentry_change(new_dentry, c);
	return r ? r : guard_dentry_change(old, c);
}

SEC("lsm/inode_rename")
int BPF_PROG(guard_rename, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
	     struct dentry *new_dentry, int ret)
{
	struct guard_config *c = armed_config();
	if (ret || !c)
		return ret;
	int r = guard_dentry_change(old_dentry, c);
	return r ? r : guard_dentry_change(new_dentry, c);
}

SEC("lsm/inode_setattr")
int BPF_PROG(guard_setattr, struct mnt_idmap *idmap, struct dentry *dentry, struct iattr *attr,
	     int ret)
{
	struct guard_config *c = armed_config();
	if (ret || !c)
		return ret;
	if (maybe_in_usr(dentry, c))
		return denied(D_USR);
	if (maybe_in_state(dentry, c) && current_kind(c) != TESSD)
		return denied(D_STATE);
	return 0;
}

SEC("lsm/inode_setxattr")
int BPF_PROG(guard_setxattr, struct mnt_idmap *idmap, struct dentry *dentry, const char *name,
	     const void *value, size_t size, int flags, int ret)
{
	struct guard_config *c = armed_config();
	if (ret || !c)
		return ret;
	if (maybe_in_usr(dentry, c))
		return denied(D_USR);
	if (maybe_in_state(dentry, c) && current_kind(c) != TESSD)
		return denied(D_STATE);
	return 0;
}

SEC("lsm/sb_umount")
int BPF_PROG(guard_umount, struct vfsmount *mnt, int flags, int ret)
{
	if (ret || !armed_config())
		return ret;
	if (mnt->mnt_sb->s_magic == BPF_FS_MAGIC)
		return denied(D_BPFFS);
	return 0;
}

// kexec would replace the running kernel (and this policy) without resetting TPM PCRs.
SEC("lsm/kernel_read_file")
int BPF_PROG(guard_kexec_file, struct file *file, enum kernel_read_file_id id, bool contents, int ret)
{
	if (ret || !armed_config())
		return ret;
	if (id == READING_KEXEC_IMAGE || id == READING_KEXEC_INITRAMFS)
		return denied(D_KEXEC);
	return 0;
}

SEC("lsm/kernel_load_data")
int BPF_PROG(guard_kexec_load, enum kernel_load_data_id id, bool contents, int ret)
{
	if (ret || !armed_config())
		return ret;
	if (id == LOADING_KEXEC_IMAGE)
		return denied(D_KEXEC);
	return 0;
}

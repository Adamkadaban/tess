// SPDX-License-Identifier: GPL-2.0
// tess-guard: BPF-LSM policy that keeps even uid 0 away from the TPM and from tessd's memory.
// Pinned in bpffs and self-protecting (bpf(), bpffs unlink/umount, kexec), so it lasts until reboot.
// All kernel pointer walks are direct BTF loads, which stay legal under lockdown=confidentiality.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define EPERM 1
#define FMODE_WRITE 0x2
#define S_IFMT 00170000
#define S_IFCHR 0020000
#define BPF_FS_MAGIC 0xcafe4a11

char LICENSE[] SEC("license") = "GPL";

struct guard_config {
	__u32 armed;
	__u32 tpm_rdev[2];
	__u32 tessd_dev;
	__u64 tessd_ino;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct guard_config);
} guard_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 8);
	__type(key, __u32);
	__type(value, __u64);
} denials SEC(".maps");

enum { D_TPM, D_PTRACE, D_KILL, D_BPF, D_BPFFS, D_BINARY, D_KEXEC };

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

static __always_inline bool is_tessd_inode(struct inode *ino, struct guard_config *c)
{
	return ino && ino->i_ino == c->tessd_ino && ino->i_sb->s_dev == c->tessd_dev;
}

static __always_inline bool is_tessd(struct task_struct *t, struct guard_config *c)
{
	struct mm_struct *mm = t->mm;
	if (!mm)
		return false;
	struct file *exe = mm->exe_file;
	if (!exe)
		return false;
	return is_tessd_inode(exe->f_inode, c);
}

static __always_inline bool current_is_init(void)
{
	return (bpf_get_current_pid_tgid() >> 32) == 1;
}

SEC("lsm/file_open")
int BPF_PROG(guard_file_open, struct file *file, int ret)
{
	struct guard_config *c = armed_config();
	if (ret || !c)
		return ret;
	struct inode *ino = file->f_inode;
	if ((ino->i_mode & S_IFMT) == S_IFCHR &&
	    (ino->i_rdev == c->tpm_rdev[0] || ino->i_rdev == c->tpm_rdev[1]) &&
	    !is_tessd(bpf_get_current_task_btf(), c))
		return denied(D_TPM);
	if ((file->f_mode & FMODE_WRITE) && is_tessd_inode(ino, c))
		return denied(D_BINARY);
	return 0;
}

// Covers PTRACE_ATTACH, /proc/<pid>/mem, process_vm_readv/writev, and pidfd_getfd.
SEC("lsm/ptrace_access_check")
int BPF_PROG(guard_ptrace, struct task_struct *child, unsigned int mode, int ret)
{
	struct guard_config *c = armed_config();
	if (ret || !c)
		return ret;
	if (is_tessd(child, c) || child->tgid == 1)
		return denied(D_PTRACE);
	return 0;
}

SEC("lsm/task_kill")
int BPF_PROG(guard_kill, struct task_struct *p, struct kernel_siginfo *info, int sig,
	     const struct cred *cred, int ret)
{
	struct guard_config *c = armed_config();
	if (ret || !c || sig == 0)
		return ret;
	if (is_tessd(p, c) && !current_is_init())
		return denied(D_KILL);
	return 0;
}

// Only PID 1 (systemd's own cgroup device/IP programs) may use bpf() once armed, so nobody can
// load an overriding program, read the maps, or detach these links.
SEC("lsm/bpf")
int BPF_PROG(guard_bpf, int cmd)
{
	if (!armed_config() || current_is_init())
		return 0;
	return denied(D_BPF);
}

SEC("lsm/inode_unlink")
int BPF_PROG(guard_unlink, struct inode *dir, struct dentry *dentry, int ret)
{
	struct guard_config *c = armed_config();
	if (ret || !c)
		return ret;
	if (dentry->d_sb->s_magic == BPF_FS_MAGIC)
		return denied(D_BPFFS);
	if (is_tessd_inode(dentry->d_inode, c))
		return denied(D_BINARY);
	return 0;
}

SEC("lsm/inode_rename")
int BPF_PROG(guard_rename, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
	     struct dentry *new_dentry, int ret)
{
	struct guard_config *c = armed_config();
	if (ret || !c)
		return ret;
	if (old_dentry->d_sb->s_magic == BPF_FS_MAGIC || is_tessd_inode(old_dentry->d_inode, c) ||
	    is_tessd_inode(new_dentry->d_inode, c))
		return denied(D_BINARY);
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

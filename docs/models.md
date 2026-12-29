# Face models

Face needs five neural networks. They are not part of tess or its package. Tess downloads them, unchanged,
when you set up your face. The download helper checks `deploy/models.sha256`. The daemon checks the same digests on the
bytes it loads from `/usr/share/tess/models`. Installing models requires administrator approval.

- **YuNet** finds the face. OpenCV Zoo, MIT. <https://huggingface.co/opencv/face_detection_yunet>
- **SFace** recognizes it. OpenCV Zoo, Apache-2.0. <https://huggingface.co/opencv/face_recognition_sface>
- **FRIR** recognizes it in infrared. ModelScope, MIT. <https://modelscope.cn/models/iic/cv_manual_face-recognition_frir>
- **FLIR** looks for pictures. ModelScope, MIT. <https://modelscope.cn/models/iic/cv_manual_face-liveness_flir>
- **EdgeFace-S** recognizes it. Idiap Research Institute, exported by <https://github.com/yakhyo/edgeface-onnx>

The [EdgeFace code](https://gitlab.idiap.ch/bob/bob.paper.tbiom2023_edgeface) is BSD-3-Clause, but its authors list the
[model weights](https://huggingface.co/Idiap/EdgeFace-S-GAMMA) as CC BY-NC-SA 4.0, which rules out commercial use.

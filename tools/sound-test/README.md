# The kernel's sound mixer, on the host

`src/driver/sound/mixer.zig` adds up what programs and the desktop play. The
test gives it a device that only collects frames and checks that two programs
are added sample by sample, that a loud sum is cut off and does not wrap, that
every frame written comes out once and in order whatever pieces the device
takes, that a program cannot run ahead of its ring, and that effects have the
length and pitch their notes say.

    sh tools/sound-test/run.sh

What a card really plays shows in QEMU: `-audiodev wav,id=w,path=out.wav`
with `virtio-sound-pci`, `intel-hda` + `hda-output` or `AC97` on it, and `beep`
in the shell.

# The desktop's dirty regions, on the host

`src/ui/desktop/dirty.zig` turns what a frame changed into the rects that are
copied to the screen. A pixel it leaves out stays old on the panel. The test
marks random rects on screens of every shape the boot loader may pick (its
limit is on the area, so 1600x1200 and 1080x1920 are among them) and checks
that each marked pixel is in exactly one rect, and that a rect never leaves the
screen.

    sh tools/dirty-test/run.sh

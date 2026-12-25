# logfmt against std.fmt

`src/util/logfmt.zig` prints every kernel log line through one function; its
output has to be what `std.fmt` gives for the same format string. This test
formats the same arguments with both, for each specifier and argument type the
kernel uses and for every buffer size from none to enough, and compares text,
truncation and the bytes after the end.

    sh tools/logfmt-test/run.sh

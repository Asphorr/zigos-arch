# tasks-test

Runs `src/proc/task_lists.zig`, `deadlines.zig` and `runqueue.zig` on the host,
each against a plain model of what it should be, and the lists with several
threads at once.

    bash tools/tasks-test/run.sh

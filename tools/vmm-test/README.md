# Address-space test harness

Drives [`src/mm/vmm.zig`](../../src/mm/vmm.zig) and
[`src/mm/user_tables.zig`](../../src/mm/user_tables.zig) under `zig test`,
off-target, in seconds.

Both run as they are, with the live `pte.zig`, `layout.zig` and `addr.zig`.
`stub/` stands in for what they call: a "physical memory" that is one static
array, a frame allocator that counts references and panics on a double free,
swap slots as a count, a TLB that remembers the last flush. A freed frame is filled
with a word that is present and leads out of the physmap, so a walk through
a freed table panics.

## Run it

```sh
tools/vmm-test/run.sh
ZIG=/opt/zig-x86_64-linux-0.15.2/zig tools/vmm-test/run.sh
```

## What's pinned (`test.zig`)

| test | proves |
|------|--------|
| random operations | 8 seeds x 6000 ops over up to three address spaces (faults, installs, unmap of a page and of a range, reprotect, evictions, fork, destroy), with failed allocations: after every op each page of five runs (the window's edges, a 2 MB and a 1 GB edge) has the model's PTE word, every frame the model's reference count; a range is flushed once, whole, with every frame still held; at the end no frame, table or slot is left |
| a new address space | the kernel's three slots and an empty user half; both failed allocations leave nothing behind |
| unmapping takes out the tables | exact table count after each step, tables not free before `flush`, ranges outside the window ignored |
| a page on swap keeps its table | unmapping its neighbour does not take the PT |
| more than one Reclaim chunk | 1200 pages, none free before `flush` |
| outside the user window | `BadVA` / null, no table made |
| faults of four threads | same pages at once: one frame a page, no table lost |
| fork beside evictions and faults | 4000 forks while another thread takes pages away and brings them back without the lock: every reference balanced, to frames and to swap slots |

Mutants checked when this landed (each killed): a table linked by a plain
store, the losing table not given back, an install over a page on swap,
emptiness tested by PRESENT, a table or a page freed before the flush, a
missing PD or PT stepped over too far, a span past the end of its range, the
end not rounded up, write given to a shared frame, a fork that leaves the
parent writable, sends no flush, keeps the reference of a lost race or
copies device memory (it never ends), PDs left behind by destroy, the vmalloc
slot not inherited, no flush when Reclaim has no frame, a Reclaim that
forgets its span then, frees before the flush or covers less than the range,
the same frame reported as a new mapping.

Not killed: `shareLeaf` that does not look at a read-only entry again once it
holds the reference. The window is a few instructions wide, and today the
write side of `as_lock` keeps it shut.

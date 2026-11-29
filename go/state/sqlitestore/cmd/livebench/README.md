# livebench

`livebench` measures a State's live path on the SQLite store: live rows
rewritten many times a second, beside persistent writes that must stay
quick, with watchers on the State and clients following it over keywire
connections. It lives in the `go/state/sqlitestore` module, so SQLite
stays out of the core module; `make check` runs its smoke test
(`TestSmoke`, a one-second scenario with every part in it).

```sh
cd go/state/sqlitestore
go run ./cmd/livebench -fullfsync                  # the reference workload, 60 s
go run ./cmd/livebench -h                          # every flag, with its default
```

## What it does

One State on a `sqlitestore` database in WAL mode with `synchronous=FULL`
(as the store requires); `-fullfsync` also sets `fullfsync` and
`checkpoint_fullfsync` (darwin only), so a commit reaches the disk's
platters or flash rather than its cache. The database is a new file in a
temporary directory (or in `-dir`), removed at the end.

- **Runs** (`-runs`): each owns a live collection `live/<run>` and, every
  `-tick`, rewrites its one row there in one `Update`, `-grow` KiB longer
  than the last, until it would pass `-cap` KiB. With `-hold N` it then
  rewrites the row at the cap for N more ticks. The next tick is the
  **terminal** one: one `Update` writes the row, at the cap, as a new
  persistent row of `done/<run>` and deletes the live row; then the cycle
  starts again from empty.
- **Small writers** (`-small`, `-small-size`): each writes one new
  persistent row of `-small-size` bytes every interval (by default two
  writers, every 100 ms and every 200 ms, 1 KiB each). They stand for an
  application's ordinary writes, measured to see how much the live load
  delays them.
- **Local watchers**: each live collection has two `State.Watch`
  subscribers, one reading as fast as it can, one pausing `-slow` after
  each batch (whose rows coalesce, as section 2.2 of
  [spec/state.md](../../../../../spec/state.md) says).
- **Clients** (`-clients`, `-reconnect`): the State is served by a Node
  on loopback WebSocket; each client is a member device with a keywire
  Network of its own that subscribes, through a `state.Client`, to every
  run's live collection. With `-reconnect`, each client drops its
  connection that often (the clients staggered across the interval),
  connects again with a new handshake, and resumes each subscription from
  the cursor it reached.

Load follows planned times: tick k of a run is planned at k × tick from
the start, and a tick reached late runs at once, so a backlog shows as
lateness, not as fewer writes. Every latency is measured from the planned
time, so it includes waiting for the State's update lock (updates are
serialized per State) and any backlog:

| line | from | to |
|---|---|---|
| `live-tx`, `terminal-tx` | `Update` called | `Update` returned |
| `live-plan`, `terminal-plan`, `small<i>-plan` | planned time | `Update` returned |
| `local-delivery` | planned time of the row's tick | the fast local watcher holds the batch |
| `client-delivery` | planned time of the row's tick | a client holds the batch (a resumed subscription's first batch is not counted) |
| `reconnect` | old connection closed | every subscription's first batch on the new one |

It also reports:

- planned, completed and **late** ticks: a tick is late when the run's
  previous write ended after its planned time, a transient lateness the
  run then catches up on;
- the **commit drain**: how long past the planned end the last write
  committed, so what was left of any backlog when the load stopped;
- the **delivery drain**: after the last commit, the scenario reads the
  version of each live collection's last write and waits, up to `-drain`
  (10 s), for every subscription to hold it, before stopping the readers
  and joining them; it reports how long the fast watchers, the slow
  watchers and the clients took, and how many subscriptions missed the
  deadline. Clients stop reconnecting once the load is over. So every
  delivery the load caused is counted, the last ones included;
- bytes delivered per second, the sampled peak `HeapInuse` and the
  process's peak RSS (Node and clients together).

Quantiles are bucket upper bounds of a fixed histogram (at most about 3%
above the true value; a value past about 73 minutes is reported as the
maximum observed), so a run of any length holds the same memory. A live
write still runs a SQLite transaction, with nothing in it to commit to
disk, so live writes queue behind persistent commits.

## Scenarios

| scenario | flags |
|---|---|
| reference | (defaults) 8 runs, 50 ms tick, 4 KiB per tick to a 256 KiB cap, small writes every 100 ms and 200 ms |
| hold-at-cap | `-grow 64 -hold 200`: the row reaches the cap in 4 ticks, then is rewritten at 256 KiB for 10 s before its terminal write |
| 10x | `-runs 32 -tick 20ms -grow 16`: 4 times the runs at 2.5 times the rate, so 10 times the live writes (1600/s); a cycle is 16 ticks, so about 38 times the terminal writes |
| fan-out | `-clients 8 -reconnect 10s`: the reference, followed by 8 clients over keywire (64 subscriptions), each reconnecting every 10 s |

All take `-fullfsync` on darwin. The reference workload writes 160 live
rows a second (about 21.7 MiB/s of live data) and 2.5 terminal rows of
256 KiB a second, beside 15 small writes a second.

## Results

These are observed results, not guarantees. Mac Studio (Apple M5 Max,
18 cores, 128 GiB, internal SSD), macOS 27.2, Go 1.27.3,
`modernc.org/sqlite` 1.62.0, WAL, `synchronous=FULL`, `fullfsync=1`,
`checkpoint_fullfsync=1`; keywire at `b54606c` with this benchmark. Each
scenario ran 3 times for 60 s, one after another on an otherwise idle
machine; each cell is the range of the three runs' values (p99 unless
named), in ms.

| | reference | hold-at-cap | 10x | fan-out |
|---|---|---|---|---|
| small writes, p99 (both writers) | 14.2–50.3 | 13.1–22.0 | 172–210 | 15.7–28.8 |
| small writes, max (worst writer) | 61–188 | 47–57 | 202–320 | 60–152 |
| terminal commit, p99 | 62–86 | 54–58 | 193–210 | 57–60 |
| terminal commit, p50 | 27–29 | 27–30 | 94–101 | 25–26 |
| live write, p99 | 11.3–19.9 | 11.5–13.4 | 180–197 | 11.8–12.9 |
| local delivery, p99 | 11.3–19.9 | 11.5–13.4 | 180–197 | 13.6–14.4 |
| client delivery, p99 (max) | | | | 16.3–17.3 (21–170) |
| reconnect, p99 (48 per run) | | | | 12.8–17.7 |
| late ticks | 8–60 of 9600 | 2–11 of 9600 | 54889–58590 of 96000 | 6–36 of 9600 |
| commit drain | 8–11 | 10–14 | 27–59 | 10–13 |
| delivery drain: fast / slow / clients | 0 / 102–113 / – | 0 / 95–114 / – | 0 / 43–76 / – | 0–2 / 90–96 / 1–4 |
| peak HeapInuse / RSS, MiB | 11–12 / 41 | 12 / 39–41 | 36–37 / 70–71 | 84–91 / 145–153 |

Every planned tick completed in every run, and every subscription held
its collection's last version well within the 10 s drain deadline (none
missed it). The slow watchers' delivery drain is their pause after the
batch before last. The raw output of each run holds more (live and
terminal `Update` times alone, delivered bytes per second: 21.7 MiB/s to
local watchers at the reference, 158 MiB/s to the fan-out's clients). The
fan-out's memory counts the 8 clients too, which run in the same process,
with their connections and subscriptions.

One reference run and one fan-out run each held a stall of about 150 to
190 ms, which every write and delivery in flight shared: it is the
reference's small-write p99 of 50 ms and the fan-out's 170 ms client
maximum. An earlier set of the same runs, before delivery drains were
measured, showed small-write p99 of 17.8–36.7 ms and terminal p99 of
48–80 ms at the reference.

At 10x the store does not keep up at each moment: 57–61% of the ticks
start late, and every latency, the small writes' included, rises well
past 100 ms at p99, since every write waits its turn behind terminal
commits of 256 KiB. That lateness is transient within each run: the
commit drain, what was left of the backlog when the load stopped, was at
most 59 ms, and every subscription had taken the last versions within
76 ms of the last commit.

## Stated bound

On that hardware, with `fullfsync` on, keywire states the following
bound for the reference workload, from the six reference runs measured
(the three above and the earlier three) with a margin for runs like the
stalled one. It is a target that `livebench` checks there, not a
guarantee for any run or machine:

- small persistent writes commit with **p99 ≤ 75 ms** from their planned
  time (worst run observed: 50.3 ms);
- terminal commits (a 256 KiB persistent row and a live row's deletion,
  in one Update) commit with **p99 ≤ 125 ms** (worst observed: 86 ms);
- live rows reach local watchers, and 8 clients over keywire connections
  that reconnect every 10 s, with **p99 ≤ 30 ms** (worst observed:
  19.9 ms locally, 17.3 ms to clients);
- every planned write completes, and the commit drain stays under 100 ms
  (worst observed: 14 ms).

The 10x stress is outside the bound: there every write completed and the
backlog cleared within 59 ms of the end, but at p99 near 200 ms.

Other disks, other machines, and `fullfsync` off give other numbers: run
`livebench` on the target to know them.

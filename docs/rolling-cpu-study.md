# Rolling host CPU admission study

Use this offline calculator to review which window holds new work and how a change in load affects a second placement. It uses the [same allowance calculation](../internal/pressurepolicy/cpu.go) and [SQLite admission transaction](../internal/admission/sqlite_linux.go) as the controller. It opens a new disposable ledger, uses two synthetic hosts and accepts only a policy and synthetic load segments. No host counters are read and no runtime limits are changed.

## Compare a boundary

Build the Linux CLI with CGO and the pinned SQLite module. From the repository root, supply one scenario on standard input.

```sh
go build -o ./capacity-sim ./cmd/capacity-sim
./capacity-sim --cpu-study <<'JSON'
{
  "policy": {
    "mode": "redirect",
    "windows": [
      {"minutes": 5, "limit_bp": 9500},
      {"minutes": 180, "limit_bp": 5000}
    ]
  },
  "segments": [
    {"seconds": 5400, "busy_bp": 10000},
    {"seconds": 5400, "busy_bp": 0}
  ]
}
JSON
```

The last reading lands on a UTC minute boundary. Change the final segment to 5401 seconds to examine the first second of expiry. This creates one more reading in a distinct storage minute without changing the machine clock. The oldest interval contributes only the time still inside the window. A projected crossing at zero seconds does not clear a hold at equality.

* Use one to 64 positive segments totaling at most 26 hours. All but the last must be whole minutes. Load ranges from 0 to 10000 basis points of four online CPUs. Synthetic busy ticks are executing time. No steal or I/O wait is modeled.
* Use `{"seconds":180,"gap":true}` to omit measurements for longer than the 150-second continuity limit. Use `{"seconds":60,"busy_bp":0,"reboot":true}` to start a new boot with reset counters.
* The [normal policy fields](operator-handbook.md#shared-servers-and-cpu-allowances--1031) apply. No memory, disk, inode or independent runtime report is synthesized. Policies that require these signals can hold on missing evidence. Observe and warn modes leave admission unchanged.

## Read the result

The CLI signs samples with a temporary key and verifies each challenge against the synthetic sample clock. The clock describes counter history only. The writer uses real time for observation freshness and reconciliation. The simulation closes SQLite, reopens it and collects a new inventory after a new barrier. The second inventory deliberately omits the original runner. Compare `before_reopen` and `after_reopen` for the binding window, remaining full-host seconds, explanation and retained resources. Only then does the CLI request a second slot, considering the alternate on a definitive admission denial. This fixed ordering illustrates the admission gate. Production ranking also considers eligible routes and placement policy.

Manual observations from the Linux CLI built on the #1031 follow-up to `4e7aafb2` matched on both sides of the reopen.

| Synthetic input | Shared host observation | New reservation |
| --- | --- | --- |
| Example above | 180-minute average 5000 bp, zero seconds left and held. Five-minute window still has 285 seconds. | Alternate |
| One additional idle second | 180-minute average 4999.074074 bp, one second left and open. | Shared |
| Five minutes at 2000 bp, three minutes missing, one minute idle, five-minute rule alone | Counter gap, no continuous allowance | Alternate |
| Five minutes at 2000 bp then one idle minute on a new boot, five-minute rule alone | Restart, no continuous allowance | Alternate |
| Five minutes at 2000 bp, five-minute rule alone, enforce mode | 225 seconds left, admission held for independent quota readback | Alternate |

Each case retained the original 1000 mCPU, 2048 MiB RAM, 4096 MiB disk and one slot. The final total was 2000 mCPU, 4096 MiB RAM, 8192 MiB disk and two slots. These are simulated allocations. No job execution, physical containment, installed identity, throughput or deployment follows from them.

## Independent runtime evidence

The [host service](../deploy/runner-cpu/README.md) controls only a separately approved boundary. Its [readback](../internal/runnercpu/boundary_linux.go) and the [writer check](../internal/pressurepolicy/runtime.go) remain distinct from rolling admission. Keep runtime enforcement disabled without independent authority and the [disposable host qualification](../deploy/runner-cpu/QUALIFY.md). Record installed evidence under [#948](https://github.com/ShortCipher5/garm-capacity-controller/issues/948) and release approval under [#53](https://github.com/ShortCipher5/garm-capacity-controller/issues/53).

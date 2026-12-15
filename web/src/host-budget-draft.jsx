import React, { useState } from "react";
import { PrivatePlan } from "./private-plan.jsx";
import { BUDGET_FIELDS } from "./budget-review.js";

const same = (left, right) =>
  BUDGET_FIELDS.every((key) => left?.[key] === right?.[key]);
const valid = (v) =>
  BUDGET_FIELDS.every((key) => Number.isSafeInteger(v?.[key]) && v[key] >= 0);
const fields = (budget) =>
  Object.fromEntries(BUDGET_FIELDS.map((key) => [key, budget?.[key]]));
const inventory = (totals) => [
  totals?.cpu_millis,
  totals?.ram_mib,
  totals?.disk_mib,
];
export function HostBudgetDraft({
  target,
  generation,
  action,
  base,
  totals,
  revision,
  draft,
  pending,
  restore,
}) {
  const [saved, setSaved] = useState(null);
  // Compare the recovered values with every subsequent snapshot. A change
  // invalidates the copy action even after a successful decrypt.
  const unchanged =
    saved &&
    saved.revision === revision &&
    same(base, saved.base) &&
    JSON.stringify(inventory(totals)) === JSON.stringify(saved.inventory);
  const reserves = action === "host_headroom";
  const possible =
    unchanged &&
    (!reserves ||
      (inventory(totals).every(
        (n, i) =>
          Number.isSafeInteger(n) &&
          n > 0 &&
          n >= saved.draft[BUDGET_FIELDS[i]],
      ) &&
        saved.draft.disk_mib > 0));
  return (
    <>
      <PrivatePlan
        kind="host budget"
        selection={
          valid(draft) && valid(base)
            ? [
                {
                  target,
                  generation: generation ?? null,
                  action,
                  base: fields(base),
                  inventory: inventory(totals),
                  revision,
                  draft: fields(draft),
                },
              ]
            : []
        }
        onResume={async ([row]) => {
          if (
            !row ||
            row.target !== target ||
            row.action !== action ||
            row.generation !== (generation ?? null) ||
            !valid(row.base) ||
            !valid(row.draft)
          ) {
            setSaved(null);
            return "Select the same target, writer and budget control before comparing.";
          }
          setSaved(row);
          return "Compare the original, current and proposed budgets. Check the latest inventory before another review.";
        }}
      />
      {saved && (
        <section aria-label="Recovered host budget">
          <h3>Recovered runner ceilings</h3>
          {BUDGET_FIELDS.map((k) => (
            <p key={k}>
              {k} · original {saved.base[k]} · current {base?.[k] ?? "unknown"}{" "}
              · draft {saved.draft[k]}
            </p>
          ))}
          {pending ? (
            <p>
              Resolve the previous request using its original receipt before
              copying another draft.
            </p>
          ) : !possible ? (
            <p>
              Revision, inventory or limits differ. Review the changed
              dimensions and re-enter only appropriate values.
            </p>
          ) : draft ? (
            <p>
              Existing edits preserved. Reopen the budget control before
              replacing them.
            </p>
          ) : (
            <button type="button" onClick={() => restore(saved.draft)}>
              Copy recovered values into budget form
            </button>
          )}
          <button type="button" onClick={() => setSaved(null)}>
            Close budget comparison
          </button>
        </section>
      )}
    </>
  );
}

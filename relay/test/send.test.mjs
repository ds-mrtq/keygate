// send.js: the relay queue and answers the laptop never acted on.
//   node test/send.test.mjs
import assert from "node:assert/strict";
import { relayQueue, unheard, UNHEARD_MS, Yielded } from "../public/app/send.js";

let n = 0;
async function check(name, fn) {
  await fn();
  n++;
  console.log("ok  " + name);
}
/** A request that never answers, like one iOS froze in the background. */
const hang = (signal) => new Promise((_, no) => {
  if (signal.aborted) no(signal.reason);
  signal.addEventListener("abort", () => no(signal.reason));
});
const within = (p, ms) => Promise.race([p, new Promise((_, no) => setTimeout(() => no(new Error("chờ quá lâu")), ms))]);

await check("an answer does not wait behind a hanging state read", async () => {
  const q = relayQueue();
  const read = q.run(hang, "idle");
  const queued = q.run(hang, "idle");
  await new Promise((r) => setTimeout(r, 5));
  const sent = q.run(async () => "201", "urgent");
  assert.ok(q.urgent);
  await assert.rejects(within(read, 500), Yielded);
  await assert.rejects(within(queued, 500), Yielded);
  assert.equal(await within(sent, 500), "201");
  assert.ok(!q.urgent);
  assert.equal(await q.run(async () => "view", "idle"), "view");
});

await check("an answer or a command is never dropped for another request", async () => {
  const q = relayQueue();
  const order = [];
  const slow = (name) => async (signal) => {
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(!signal.aborted);
    order.push(name);
  };
  const all = [q.run(slow("lệnh")), q.run(slow("một"), "urgent"), q.run(slow("hai"), "urgent")];
  q.dropIdle();
  await Promise.all(all);
  assert.deepEqual(order, ["lệnh", "một", "hai"]);
});

await check("a hanging answer fails after the timeout and frees the queue", async () => {
  const q = relayQueue(20);
  await assert.rejects(within(q.run(hang, "urgent"), 500), (e) => !(e instanceof Yielded));
  assert.ok(!q.urgent);
  assert.equal(await within(q.run(async () => 1, "idle"), 500), 1);
});

await check("unheard: only a state read late enough that still lists the request", () => {
  const sent = new Map([["a/1", { at: 1000 }], ["a/2", { at: 1000 }], ["a/3", { at: 9000 }]]);
  const listed = new Set(["a/1", "a/3", "a/4"]);
  assert.deepEqual(unheard(sent, listed, 1000 + UNHEARD_MS - 1), []);
  assert.deepEqual(unheard(sent, listed, 1000 + UNHEARD_MS), ["a/1"]);
  assert.deepEqual(unheard(sent, new Set(), 1e9), []);
});

console.log(`${n} checks passed`);

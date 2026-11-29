// nextTask runs fn after the current task and all its microtasks, so a
// producer that awaits between small writes still has them coalesced.
// MessageChannel is used instead of setTimeout, which browsers clamp to 4ms.
const queue: (() => void)[] = [];
let channel: MessageChannel | undefined;

export function nextTask(fn: () => void): void {
  if (!channel) {
    channel = new MessageChannel();
    channel.port1.onmessage = () => {
      for (const f of queue.splice(0)) f();
    };
    (channel.port1 as { unref?: () => void }).unref?.();
  }
  queue.push(fn);
  if (queue.length === 1) channel.port2.postMessage(null);
}

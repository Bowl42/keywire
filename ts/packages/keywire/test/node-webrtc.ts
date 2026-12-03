// Supply the Node project with the same WebRTC API the browser projects use.
import { RTCPeerConnection } from "@roamhq/wrtc";

if (typeof globalThis.RTCPeerConnection === "undefined") {
  Object.defineProperty(globalThis, "RTCPeerConnection", {
    configurable: true,
    value: RTCPeerConnection,
  });
}

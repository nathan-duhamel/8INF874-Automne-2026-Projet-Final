// Errors the browser side reports itself (lib/client). The server's own messages are in server.ts.
export default {
  unreachable: "Can't reach the server",
  generic: "Something went wrong",
  noKeys: "There are no keys to recover",
  undecryptable: "This message couldn't be decrypted",
  undecryptableHere: "This message couldn't be decrypted on this device",
  identityMismatch: "The sender's identity doesn't match their published keys",
  devicesUnreachable: "Couldn't reach everyone's devices. Try again.",
  noRecipientKeys: "No keys for one of the recipient's devices",
  codeChanged: "This contact's security code changed. Review it before sending.",
  storageOpen: "Can't open this browser's storage",
  storage: "Storage error",
  fileGone: "This file is no longer available",
  downloadFailed: "Couldn't download the file",
  voiceUnsupported: "Voice messages aren't supported in this browser",
  micDenied: "Allow microphone access to record a voice message",
};

"use client";

import { useSyncExternalStore } from "react";

// Everything this tab is saving to the server: every change sent with api() (sending a
// message, changing a setting...), so the UI can show when something is still in flight.

let inFlight = 0;
const listeners = new Set<() => void>();
const emit = () => listeners.forEach((l) => l());

/** Counts `work` as syncing until it settles. Returns it unchanged. */
export function trackSync<T>(work: Promise<T>): Promise<T> {
  inFlight++;
  emit();
  const done = () => {
    inFlight--;
    emit();
  };
  work.then(done, done);
  return work;
}

const subscribe = (l: () => void) => {
  listeners.add(l);
  return () => listeners.delete(l);
};

/** True while anything is being saved. */
export function useSyncing(): boolean {
  return useSyncExternalStore(
    subscribe,
    () => inFlight > 0,
    () => false
  );
}

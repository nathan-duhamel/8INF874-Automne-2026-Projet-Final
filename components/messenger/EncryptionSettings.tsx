"use client";

import { useCallback, useEffect, useState } from "react";
import Sheet from "@/components/ui/Sheet";
import Loading from "@/components/ui/Loading";
import ui from "@/components/ui/ui.module.css";
import { api, errorMessage } from "@/lib/client/api";
import EncryptionGate from "@/components/chat/EncryptionGate";
import { useE2EE } from "@/lib/client/e2ee/provider";
import { timeAgo } from "@/lib/client/format";
import type { DeviceInfo } from "@/lib/types";
import { useServerEvent } from "@/lib/client/realtime";
import { useUser } from "@/lib/client/session";
import styles from "@/components/settings/settings.module.css";
import { Group, Row } from "@/components/settings/parts";
import { useT } from "@/lib/i18n/react";

export default function EncryptionSettings() {
  const user = useUser();
  const { engine, status, reset } = useE2EE();
  const t = useT();
  const [fingerprint, setFingerprint] = useState<string | null>(null);
  const [devices, setDevices] = useState<DeviceInfo[] | null>(null);
  const [removing, setRemoving] = useState<DeviceInfo | null>(null);
  const [resetOpen, setResetOpen] = useState(false);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    api<{ devices: DeviceInfo[] }>("/api/e2ee/devices").then((r) => setDevices(r.devices), (err) => setError(errorMessage(err)));
  }, []);
  useEffect(() => {
    if (!engine) return;
    engine.ownFingerprint().then(setFingerprint);
    load();
  }, [engine, load]);
  useServerEvent("e2ee-devices", ({ userId }) => userId === user.id && load());

  if (status !== "ready" || !engine) {
    return (
      <div style={{ minHeight: 320, display: "flex" }}>
        <EncryptionGate>{null}</EncryptionGate>
      </div>
    );
  }

  // a readable form of the identity fingerprint: 8 groups of 4 hex digits
  const code = fingerprint
    ? [...atob(fingerprint)].slice(0, 16).map((c) => c.charCodeAt(0).toString(16).padStart(2, "0")).join("").toUpperCase().match(/.{4}/g)!.join(" ")
    : "...";

  const removeDevice = async () => {
    if (!removing) return;
    setBusy(true);
    try {
      await api(`/api/e2ee/devices/${removing.id}`, { method: "DELETE" });
      setRemoving(null);
      load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const doReset = async () => {
    setBusy(true);
    setError(null);
    try {
      await reset(password);
      setResetOpen(false);
      setPassword("");
      load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Group title={t("settings.encryption.title")}>
        <Row icon="encrypted" label={t("settings.encryption.messages")} hint={t("settings.encryption.messagesHint")}>
          <span className={ui.chip}>{t("settings.encryption.on")}</span>
        </Row>
        <Row icon="fingerprint" label={t("settings.encryption.identity")} hint={t("settings.encryption.identityHint")}>
          <span className={`mono-body selectable ${styles.mono}`} style={{ fontSize: 12 }}>
            {code}
          </span>
        </Row>
      </Group>

      <Group title={t("settings.encryption.devices")}>
        {devices === null ? (
          <Loading label={t("settings.encryption.loadingDevices")} />
        ) : (
          devices.map((d) => (
            <Row
              key={d.id}
              icon={d.id === engine.deviceId ? "computer" : "devices_other"}
              label={d.label ?? t("settings.encryption.browser")}
              hint={t(d.id === engine.deviceId ? "settings.encryption.deviceHintThis" : "settings.encryption.deviceHint", { added: timeAgo(d.createdAt), active: timeAgo(d.lastSeenAt) })}
            >
              {d.id === engine.deviceId ? (
                <span className={ui.chip}>{t("settings.encryption.thisDevice")}</span>
              ) : (
                <button type="button" className={`${ui.btn} ${ui.small}`} onClick={() => setRemoving(d)}>
                  {t("settings.encryption.remove")}
                </button>
              )}
            </Row>
          ))
        )}
        <p className={`body-sm ${ui.faint} ${styles.footnote}`}>
          {t("settings.encryption.devicesNote")}
        </p>
      </Group>

      <Group title={t("settings.encryption.startOver")}>
        <Row icon="restart_alt" label={t("settings.encryption.reset")} hint={t("settings.encryption.resetHint")}>
          <button type="button" className={`${ui.btn} ${ui.small} ${ui.danger}`} onClick={() => setResetOpen(true)}>
            {t("settings.encryption.resetButton")}
          </button>
        </Row>
      </Group>

      {error && (
        <div className={ui.error} role="alert">
          <span className="material-symbols-rounded">error</span>
          {error}
        </div>
      )}

      <Sheet
        open={!!removing}
        icon="devices_other"
        title={t("settings.encryption.removeTitle")}
        confirmLabel={t("settings.encryption.remove")}
        danger
        busy={busy}
        onCancel={() => setRemoving(null)}
        onConfirm={removeDevice}
      >
        {t("settings.encryption.removeBody", { device: removing?.label ?? t("settings.encryption.thatBrowser") })}
      </Sheet>
      <Sheet
        open={resetOpen}
        icon="restart_alt"
        title={t("settings.encryption.resetTitle")}
        confirmLabel={t("settings.encryption.resetConfirm")}
        danger
        busy={busy}
        onCancel={() => {
          setResetOpen(false);
          setPassword("");
        }}
        onConfirm={doReset}
      >
        {t("settings.encryption.resetBody")}
        <input
          className={ui.input}
          type="password"
          placeholder={t("settings.encryption.password")}
          aria-label={t("settings.encryption.password")}
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          style={{ marginTop: 12, width: "100%" }}
        />
      </Sheet>
    </>
  );
}

"use client";

import { useEffect } from "react";
import { ConversationsProvider } from "@/lib/client/conversations";
import { E2EEProvider } from "@/lib/client/e2ee/provider";
import { RealtimeProvider } from "@/lib/client/realtime";
import { SessionProvider, useSession } from "@/lib/client/session";
import { TeamProvider } from "@/lib/client/team";
import type { SessionUser } from "@/lib/types";
import { ContextMenuProvider } from "./ContextMenu";
import LoginScreen from "./LoginScreen";
import PasswordChangeScreen from "./PasswordChangeScreen";
import Messenger from "./messenger/Messenger";

export default function Shell({ initialUser }: { initialUser: SessionUser | null }) {
  // icons show a placeholder (globals.css) until their font is in
  useEffect(() => {
    const root = document.documentElement;
    const done = () => (root.dataset.icons = "1");
    const fallback = setTimeout(done, 5000);
    if (!document.fonts?.load) done();
    else document.fonts.load('24px "Material Symbols Rounded"', "home").then(done, done);
    return () => clearTimeout(fallback);
  }, []);

  return (
    <SessionProvider initialUser={initialUser}>
      <ContextMenuProvider>
        <Gate />
      </ContextMenuProvider>
    </SessionProvider>
  );
}

function Gate() {
  const { user } = useSession();
  if (!user) return <LoginScreen />;
  // the password was reset from the CLI: nothing else until the user picks their own
  if (user.mustChangePassword) return <PasswordChangeScreen />;

  return (
    // keyed by user, so switching accounts starts every provider from scratch
    <RealtimeProvider key={user.id}>
      <E2EEProvider>
        <ConversationsProvider>
          <TeamProvider>
            <Messenger />
          </TeamProvider>
        </ConversationsProvider>
      </E2EEProvider>
    </RealtimeProvider>
  );
}

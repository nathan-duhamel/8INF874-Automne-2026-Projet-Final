import Shell from "@/components/Shell";
import { getCurrentUser } from "@/lib/server/auth";

export const dynamic = "force-dynamic";

export default async function Home() {
  // resolved on the server so a signed-in user never sees the login screen flash
  const user = await getCurrentUser();
  return <Shell initialUser={user} />;
}

// English: every string of the messenger, by area. Add a string here first, then translate it in
// the other languages' files (a language that doesn't have it yet shows the English one).
import common from "./common.ts";
import app from "./app.ts";
import settings from "./settings.ts";
import auth from "./auth.ts";
import chat from "./chat.ts";
import messages from "./messages.ts";
import team from "./team.ts";
import server from "./server.ts";
import errors from "./errors.ts";

const en = {
  ...common,
  app,
  errors,
  server,
  team,
  messages,
  chat,
  auth,
  settings,
};

export default en;

// French. Same shape as ../en; a string left out here shows in English.
import type en from "../en";
import type { Translation } from "../core";
import common from "./common.ts";
import app from "./app.ts";
import settings from "./settings.ts";
import auth from "./auth.ts";
import chat from "./chat.ts";
import messages from "./messages.ts";
import team from "./team.ts";
import server from "./server.ts";
import errors from "./errors.ts";

const fr: Translation<typeof en> = {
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

export default fr;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return Response.json({
        app: "Своя лига",
        status: "ok",
        database: Boolean(env.DB),
        bot: Boolean(env.BOT_TOKEN)
      }, {
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store"
        }
      });
    }

    return env.ASSETS.fetch(request);
  }
};

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Website order submit
    if (url.pathname === "/api/order" && request.method === "POST") {
      try {
        const data = await request.json();

        const clean = (value, max) =>
          typeof value === "string"
            ? value.trim().slice(0, max)
            : "";

        const name = clean(data.name, 100);
        const email = clean(data.email, 150);
        const requirements = clean(data.requirements, 2000);

        if (
          !name ||
          !requirements ||
          !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
        ) {
          return Response.json(
            { success: false, message: "सही जानकारी भरें।" },
            { status: 400 }
          );
        }

        const id = crypto.randomUUID();

        await env.DB.prepare(`
          INSERT INTO orders (
            id, name, business, email,
            type, budget, deadline, requirements
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `).bind(
          id,
          name,
          clean(data.business, 100),
          email,
          clean(data.type, 100),
          clean(data.budget, 100),
          clean(data.deadline, 100),
          requirements
        ).run();

        return Response.json({
          success: true,
          orderId: id,
          message: "आपका ऑर्डर सफलतापूर्वक प्राप्त हो गया।"
        });

      } catch (error) {
        return Response.json(
          {
            success: false,
            message: "ऑर्डर सेव नहीं हो सका।"
          },
          { status: 500 }
        );
      }
    }

    if (url.pathname.startsWith("/api/")) {
      return new Response("Not Found", { status: 404 });
    }

    return env.ASSETS.fetch(request);
  }
};

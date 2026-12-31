const WORKER_URL =
  "https://sm-webcraft.sm-webcraftdev.workers.dev";

export async function onRequest(context) {
  const incomingUrl = new URL(context.request.url);
  const targetUrl = new URL(incomingUrl.pathname + incomingUrl.search, WORKER_URL);

  const response = await fetch(
    new Request(targetUrl, context.request)
  );

  return response;
}

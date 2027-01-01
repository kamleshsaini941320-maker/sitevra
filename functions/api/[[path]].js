const WORKER_URL = "https://sitevra-api.sm-webcraftdev.workers.dev";

export async function onRequest(context) {
  const url = new URL(context.request.url);

  const target = new URL(
    url.pathname + url.search,
    WORKER_URL
  );

  return fetch(
    new Request(target, context.request)
  );
}

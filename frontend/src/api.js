const TOKEN_KEY = "tas_token";

export class ApiError extends Error {
  constructor(message, status = 0) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export async function api(path, options = {}) {
  const { method = "GET", body, signal } = options;
  const token = window.localStorage.getItem(TOKEN_KEY);
  const headers = { accept: "application/json" };

  if (body !== undefined) headers["content-type"] = "application/json";
  if (token) headers.authorization = "Bearer " + token;

  let response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store",
      signal
    });
  } catch (error) {
    if (error && error.name === "AbortError") throw error;
    throw new ApiError("Could not reach the Threavise server. Check your connection and retry.");
  }

  let payload = {};
  try {
    payload = await response.json();
  } catch {
    if (response.ok) throw new ApiError("The server returned an invalid response.", response.status);
  }

  if (!response.ok) {
    throw new ApiError(payload.error || "Request failed (" + response.status + ").", response.status);
  }

  return payload;
}

export function saveToken(token) {
  window.localStorage.setItem(TOKEN_KEY, token);
}

export function clearToken() {
  window.localStorage.removeItem(TOKEN_KEY);
}

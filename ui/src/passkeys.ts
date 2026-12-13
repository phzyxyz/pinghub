import { send, type Session } from "./api";

type Challenge<T> = { id: string; options: { publicKey: T } };

export const supportsPasskeys = () =>
  window.isSecureContext &&
  !!window.PublicKeyCredential &&
  typeof PublicKeyCredential.parseCreationOptionsFromJSON === "function" &&
  typeof PublicKeyCredential.parseRequestOptionsFromJSON === "function" &&
  typeof PublicKeyCredential.prototype.toJSON === "function";

function post<T>(path: string, body: unknown) {
  return send<T>(path, { method: "POST", body: JSON.stringify(body) });
}

async function promptDevice(request: Promise<Credential | null>) {
  try {
    const result = await request;
    if (result instanceof PublicKeyCredential) return result.toJSON();
  } catch (error) {
    if (error instanceof Error && error.name === "InvalidStateError")
      throw new Error("This device already has a registered passkey.");
  }
  throw new Error("Passkey confirmation did not finish. Try again or use your password.");
}

export async function authenticate(user: string, renew: boolean) {
  if (!user) throw new Error("Enter the username for this passkey.");
  if (!supportsPasskeys())
    throw new Error("Use a current browser on localhost or HTTPS, or sign in with your password.");
  const { id, options } = await post<Challenge<PublicKeyCredentialRequestOptionsJSON>>("/api/passkey", {
    user,
    renew,
  });
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey);
  const credential = await promptDevice(navigator.credentials.get({ publicKey }));
  return post<Session>("/api/passkey", { user, renew, id, credential });
}

export async function register(label: string) {
  const { id, options } = await post<Challenge<PublicKeyCredentialCreationOptionsJSON>>("/api/security", {
    action: "register",
    label,
  });
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey);
  const credential = await promptDevice(navigator.credentials.create({ publicKey }));
  await post("/api/security", { action: "finish", id, credential });
}

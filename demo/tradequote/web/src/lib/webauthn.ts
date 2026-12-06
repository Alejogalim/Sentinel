// Browser half of the Vouch passkey ceremony.
//
// The core sends WebAuthn options as JSON with base64url strings. Browsers want
// ArrayBuffers, so every challenge / credential id / user id is decoded going
// in, and every binary field on the credential is encoded going out.

export type Base64Url = string

export type CredentialDescriptorJSON = {
  id: Base64Url
  type?: PublicKeyCredentialType
  transports?: AuthenticatorTransport[]
}

export type CreationOptionsJSON = {
  challenge: Base64Url
  rp: PublicKeyCredentialRpEntity
  user: { id: Base64Url; name: string; displayName?: string }
  pubKeyCredParams: PublicKeyCredentialParameters[]
  timeout?: number
  attestation?: AttestationConveyancePreference
  authenticatorSelection?: AuthenticatorSelectionCriteria
  excludeCredentials?: CredentialDescriptorJSON[]
  extensions?: AuthenticationExtensionsClientInputs
}

export type RequestOptionsJSON = {
  challenge: Base64Url
  timeout?: number
  rpId?: string
  allowCredentials?: CredentialDescriptorJSON[]
  userVerification?: UserVerificationRequirement
}

export type PublicKeyCredentialJSON = {
  id: string
  rawId: string
  type: PublicKeyCredentialType
  response: Record<string, unknown>
  clientExtensionResults?: AuthenticationExtensionsClientOutputs
  authenticatorAttachment?: AuthenticatorAttachment | null
}

const PAD = '='

export function base64urlToBuffer(value: Base64Url): ArrayBuffer {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error('The core sent an empty base64url value.')
  }
  const normalised = value.replace(/-/g, '+').replace(/_/g, '/')
  const padded = normalised + PAD.repeat((4 - (normalised.length % 4)) % 4)
  let binary: string
  try {
    binary = atob(padded)
  } catch {
    throw new Error('The core sent a value that is not valid base64url.')
  }
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i)
  return bytes.buffer
}

export function bufferToBase64url(buffer: ArrayBuffer): Base64Url {
  const bytes = new Uint8Array(buffer)
  let binary = ''
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i])
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function passkeysSupported(): boolean {
  if (typeof window === 'undefined') return false
  if (typeof window.PublicKeyCredential !== 'function') return false
  return typeof navigator !== 'undefined' && typeof navigator.credentials?.create === 'function'
}

export function secureContextOk(): boolean {
  return typeof window !== 'undefined' && window.isSecureContext !== false
}

export function creationOptionsToBrowser(pk: CreationOptionsJSON): PublicKeyCredentialCreationOptions {
  if (!pk?.challenge) throw new Error('The core did not send a challenge for enrolment.')
  if (!pk.user?.id) throw new Error('The core did not send a user id for enrolment.')
  const { challenge, user, excludeCredentials, ...rest } = pk
  const out: PublicKeyCredentialCreationOptions = {
    ...(rest as unknown as PublicKeyCredentialCreationOptions),
    challenge: base64urlToBuffer(challenge),
    user: {
      ...user,
      id: base64urlToBuffer(user.id),
      displayName: user.displayName ?? user.name,
    },
  }
  if (excludeCredentials) {
    out.excludeCredentials = excludeCredentials.map((c) => ({
      id: base64urlToBuffer(c.id),
      type: c.type ?? 'public-key',
      transports: c.transports,
    }))
  }
  return out
}

export function requestOptionsToBrowser(pk: RequestOptionsJSON): PublicKeyCredentialRequestOptions {
  if (!pk?.challenge) throw new Error('The core did not send a challenge for sign in.')
  const { challenge, allowCredentials, ...rest } = pk
  const out: PublicKeyCredentialRequestOptions = {
    ...(rest as unknown as PublicKeyCredentialRequestOptions),
    challenge: base64urlToBuffer(challenge),
  }
  if (allowCredentials) {
    out.allowCredentials = allowCredentials.map((c) => ({
      id: base64urlToBuffer(c.id),
      type: c.type ?? 'public-key',
      transports: c.transports,
    }))
  }
  return out
}

export async function createPasskey(pk: CreationOptionsJSON): Promise<PublicKeyCredential> {
  const credential = await navigator.credentials.create({ publicKey: creationOptionsToBrowser(pk) })
  if (!credential) throw new Error('The browser returned no passkey.')
  return credential as PublicKeyCredential
}

export async function getPasskey(pk: RequestOptionsJSON): Promise<PublicKeyCredential> {
  const credential = await navigator.credentials.get({ publicKey: requestOptionsToBrowser(pk) })
  if (!credential) throw new Error('The browser returned no passkey.')
  return credential as PublicKeyCredential
}

// The shape POST /api/vouch/register/finish and /login/finish expect: the
// browser credential flattened to JSON with base64url binary fields.
export function credentialToJSON(credential: PublicKeyCredential): PublicKeyCredentialJSON {
  const response = credential.response as AuthenticatorResponse & {
    clientDataJSON: ArrayBuffer
    attestationObject?: ArrayBuffer
    authenticatorData?: ArrayBuffer
    signature?: ArrayBuffer
    userHandle?: ArrayBuffer | null
    getTransports?: () => string[]
  }

  const json: PublicKeyCredentialJSON = {
    id: credential.id,
    rawId: bufferToBase64url(credential.rawId),
    type: credential.type as PublicKeyCredentialType,
    response: {},
  }

  if (credential.authenticatorAttachment) {
    json.authenticatorAttachment = credential.authenticatorAttachment as AuthenticatorAttachment
  }
  if (typeof credential.getClientExtensionResults === 'function') {
    json.clientExtensionResults = credential.getClientExtensionResults()
  }

  if (response.attestationObject) {
    json.response = {
      clientDataJSON: bufferToBase64url(response.clientDataJSON),
      attestationObject: bufferToBase64url(response.attestationObject),
      transports: response.getTransports?.() ?? [],
    }
    return json
  }

  json.response = {
    clientDataJSON: bufferToBase64url(response.clientDataJSON),
    authenticatorData: response.authenticatorData ? bufferToBase64url(response.authenticatorData) : '',
    signature: response.signature ? bufferToBase64url(response.signature) : '',
    userHandle: response.userHandle ? bufferToBase64url(response.userHandle) : null,
  }
  return json
}

// Human sentence for a failed ceremony, plus what to do next.
export type CeremonyProblem = { text: string; next: string; kind: 'error' | 'info' }

export function describeCeremonyError(error: unknown, action: 'enrolment' | 'sign in'): CeremonyProblem {
  if (error instanceof DOMException) {
    switch (error.name) {
      case 'NotAllowedError':
        return {
          kind: 'info',
          text: `The ${action} prompt was dismissed, or it timed out.`,
          next: 'Nothing changed. Try again and approve the passkey prompt when it appears.',
        }
      case 'InvalidStateError':
        return {
          kind: 'error',
          text: 'This device already has a passkey for that name.',
          next: 'Use “Sign in with a passkey” instead.',
        }
      case 'SecurityError':
        return {
          kind: 'error',
          text: 'This page is not a secure context, so passkeys are blocked.',
          next: 'Open Tradequote on https, or on localhost, and try again.',
        }
      case 'NotSupportedError':
        return {
          kind: 'error',
          text: 'This browser or device has no usable passkey authenticator.',
          next: 'Try a browser with passkeys, or a device with Touch ID, Windows Hello or a security key.',
        }
      case 'AbortError':
        return {
          kind: 'info',
          text: `The ${action} was interrupted.`,
          next: 'Try again and keep this tab in front until the prompt finishes.',
        }
      case 'ConstraintError':
        return {
          kind: 'error',
          text: 'This authenticator cannot satisfy the options the core asked for.',
          next: 'Try another browser or device, or enrol a security key.',
        }
      default:
        return {
          kind: 'error',
          text: `${action === 'enrolment' ? 'Enrolment' : 'Sign in'} stopped: ${error.name}.`,
          next: 'Try again. If it keeps happening, use a different browser.',
        }
    }
  }
  const message = error instanceof Error ? error.message : 'unknown error'
  return {
    kind: 'error',
    text: `The browser could not finish the ${action}: ${message}`,
    next: 'Try again. Everything else in Tradequote still works.',
  }
}

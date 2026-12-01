export type DevicePlatform =
  | 'web_browser'
  | 'macos'
  | 'windows'
  | 'linux'
  | 'ios'
  | 'android';

export type DeviceTrustStatus =
  | 'pending'
  | 'trusted'
  | 'quarantined'
  | 'revoked';

export type DeviceAttestationKind = 'software_webcrypto';

export interface EcP256PublicJwk {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
  ext?: boolean;
  key_ops?: string[];
}

export interface DeviceRecord {
  id: string;
  orgId: string;
  employeeId: string;
  deviceName: string;
  platform: DevicePlatform;
  publicKeyJwk: EcP256PublicJwk;
  keyFingerprint: string;
  cfDeviceId: string | null;
  cfIdentityIssuer: string | null;
  cfIdentitySubject: string | null;
  trustStatus: DeviceTrustStatus;
  attestationKind: DeviceAttestationKind;
  enrolledBy: string;
  enrolledAt: number;
  revokedAt: number | null;
  revokedReason: string | null;
  lastSeenAt: number | null;
}

export interface EnrollmentChallengeResponse {
  challengeId: string;
  orgId: string;
  employeeId: string;
  deviceName: string;
  platform: DevicePlatform;
  challengeNonce: string;
  expiresAt: number;
}

export interface DeviceStatusResponse {
  deviceId: string;
  orgId: string;
  employeeId: string;
  employeeStatus: string;
  trustStatus: DeviceTrustStatus;
  attestationKind: DeviceAttestationKind;
  keyFingerprint: string;
  enrolledAt: number;
  revokedAt: number | null;
  revokedReason: string | null;
  lastSeenAt: number | null;
}

export interface DeviceVerifyResponse {
  verified: true;
  deviceId: string;
  orgId: string;
  employeeId: string;
  keyFingerprint: string;
  attestationKind: DeviceAttestationKind;
  nonceConsumed: true;
}

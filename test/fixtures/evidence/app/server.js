// Evidence fixture: every kind of detection the evidence CBOM distinguishes.
import crypto from 'node:crypto';

const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
const ecdh = crypto.createECDH('prime256v1');
// RSA is mentioned in this comment and is not counted.
const kem = 'ML-KEM-768';
export { publicKey, ecdh, kem };

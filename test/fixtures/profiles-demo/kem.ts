import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa';
export const k1 = ml_kem768.keygen();
export const k2 = ml_kem1024.keygen();
export const s1 = ml_dsa65.keygen();
export const s2 = ml_dsa87.keygen();

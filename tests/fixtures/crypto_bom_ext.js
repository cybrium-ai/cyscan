import { MlKem768 } from "mlkem";                 // PQC +1
const oqs = require("liboqs-node");               // PQC +1
const a = crypto.createCipheriv("des-cbc", k, iv);  // weak cipher +1
const b = crypto.createCipheriv("rc4", k, iv);      // weak cipher +1
const ok = crypto.createCipheriv("aes-256-gcm", k, iv); // 0
// createCipheriv("des") mlkem kyber in a comment must not fire
const s = "createCipheriv des rc4 mlkem";

const crypto = require('crypto');
const kex = crypto.createECDH('prime256v1');
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);

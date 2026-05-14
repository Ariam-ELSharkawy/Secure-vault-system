const https = require('https');
const fs = require('fs');
const path = require('path');
const app = require('./app');

const PORT = process.env.PORT || 3000;
const SSL_PORT = process.env.SSL_PORT || 3443;

// Load SSL certificates
// In a real production environment, these would be valid certs from Let's Encrypt
// For this project, we assume self-signed certs are generated in the 'certs' folder
const certPath = path.join(__dirname, '../certs');
const options = {
    key: fs.readFileSync(path.join(certPath, 'key.pem')),
    cert: fs.readFileSync(path.join(certPath, 'cert.pem'))
};

// Start HTTPS server
https.createServer(options, app).listen(SSL_PORT, () => {
    console.log(`🔒 Secure Vault API running on https://localhost:${SSL_PORT}`);
});

// Also keep HTTP for redirection or local testing (optional)
app.listen(PORT, () => {
    console.log(`🚀 Secure Vault API (HTTP) running on http://localhost:${PORT}`);
});

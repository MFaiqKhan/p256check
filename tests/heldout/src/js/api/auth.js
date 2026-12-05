const fs = require('fs');
const jwt = require('jsonwebtoken');

const PRIVATE_KEY = fs.readFileSync(process.env.JWT_KEY_PATH);
const PUBLIC_KEY = fs.readFileSync(process.env.JWT_PUB_PATH);

function issue(user) {
  return jwt.sign(
    { sub: user.id, roles: user.roles },
    PRIVATE_KEY,
    { algorithm: 'ES384', expiresIn: '10m', issuer: 'api.example.com' },
  );
}

function authenticate(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.replace(/^Bearer /, '');
  try {
    req.user = jwt.verify(token, PUBLIC_KEY, { algorithms: ['ES384'] });
    return next();
  } catch (err) {
    return res.status(401).json({ error: 'invalid_token' });
  }
}

module.exports = { issue, authenticate };

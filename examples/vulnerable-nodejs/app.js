// Intentionally vulnerable Node.js code for scanner demos only. Do not deploy.
const express = require('express');
const child_process = require('child_process');
const fs = require('fs');
const crypto = require('crypto');
const sqlite3 = require('sqlite3');
const app = express();

const DEMO_SECRET = 'demo_secret_12345';

app.get('/ping', (req, res) => {
  const host = req.query.host || '127.0.0.1';
  child_process.exec('ping -c 1 ' + host, (err, stdout) => res.send(stdout || String(err)));
});

app.get('/read', (req, res) => {
  const file = req.query.file || 'README.md';
  res.send(fs.readFileSync(file, 'utf8'));
});

app.get('/user', (req, res) => {
  const name = req.query.name || 'guest';
  const db = new sqlite3.Database(':memory:');
  db.get("SELECT * FROM users WHERE name = '" + name + "'", (err, row) => res.json(row || {}));
});

app.get('/hash', (req, res) => {
  res.send(crypto.createHash('md5').update(req.query.password || 'password').digest('hex'));
});

app.get('/log', (req, res) => {
  console.log('secret=' + DEMO_SECRET + ' token=' + req.query.token);
  res.send('logged');
});

app.listen(3000, '0.0.0.0');

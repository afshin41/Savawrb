const express = require('express');
const fetch = require('node-fetch');
const bodyParser = require('body-parser');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
app.use(bodyParser.json({ limit: '30mb' }));

app.use((req,res,next)=>{
  res.setHeader('Access-Control-Allow-Origin','*');
  res.setHeader('Access-Control-Allow-Headers','Content-Type');
  res.setHeader('Access-Control-Allow-Methods','POST, OPTIONS, GET');
  if(req.method==='OPTIONS') return res.status(200).end();
  next();
});

const IV_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;

function deriveKeyFromUrl(url){
  const hash = crypto.createHash('sha256').update(url).digest();
  return hash.slice(0,16);
}

function decryptAES(base64Data,keyBuffer){
  const data = Buffer.from(base64Data,'base64');
  const iv = data.slice(0,IV_LENGTH);
  const encrypted = data.slice(IV_LENGTH,data.length-AUTH_TAG_LENGTH);
  const tag = data.slice(data.length-AUTH_TAG_LENGTH);
  const decipher = crypto.createDecipheriv('aes-128-gcm',keyBuffer,iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(encrypted),decipher.final()]).toString('utf8');
}

function encryptAES(text,keyBuffer){
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv('aes-128-gcm',keyBuffer,iv);
  const encrypted = Buffer.concat([cipher.update(Buffer.from(text,'utf8')),cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv,encrypted,tag]).toString('base64');
}

app.post('/api/route', async (req,res)=>{
  try{
    const { url, data } = req.body;
    if(!url || !data) return res.status(400).json({ error:'url or data missing' });

    const key = deriveKeyFromUrl(url);
    const decrypted = decryptAES(data,key);
    const payload = JSON.parse(decrypted);
    const realUrl = payload.realUrl;
    if(!realUrl) return res.status(400).json({ error:'realUrl missing' });

    const siteResp = await fetch(realUrl,{ redirect:'follow' });
    const contentType = siteResp.headers.get('content-type') || 'text/html';
    const text = await siteResp.text();

    const encryptedResp = encryptAES(text,key);
    res.json({ data: encryptedResp, contentType });
  } catch(e){
    console.error(e);
    res.status(500).json({ error:'Server Error' });
  }
});

app.get('/health',(req,res)=>res.send('ok'));

app.listen(PORT,()=>console.log(`Proxy server running on port ${PORT}`));
# cerrojo
 
Sistema para compartir PDFs con control de acceso. Subes un archivo, defines quién puede verlo, y si en algún momento quieres que esa persona ya no pueda abrirlo, lo bloqueas desde tu panel y listo.
 
El archivo nunca le llega directamente al receptor, solo un enlace que expira en 60 segundos, una vez que revocas, ese enlace deja de funcionar aunque lo tenga guardado.
 
---
 
## por que existe esto
 
Nacio de una propuesta de arquitectura para manejar documentos con acceso controlado. Esto es básicamente esa idea corriendo.
 
---
 
## Que hace
 
- el sender sube el PDF y elige quién puede verlo
- el archivo se guarda encriptado (AES-256-GCM)
- el receptor pide acceso, el servidor revisa y le da un enlace firmado que dura 60 segundos
- si el sender revoca, se corta el acceso de inmediato
- si alguien intenta reenviar el archivo y la política no lo permite, queda bloqueado y registrado en el log
---
 
## Stack
 
node + express, jwt, crypto nativo de node para la encriptación, multer para los uploads, y el frontend es html/css/js sin frameworks.
 
todo en memoria, no hay base de datos. si reinicias el servidor se van los archivos — es una demo.
 
---
 
## Correrlo
 
```bash
npm install
cp .env.example .env
node server.js
```
 
entra a `http://localhost:3000`
 
el .env necesita esto:
 
```
PORT=3000
JWT_SECRET=lo_que_sea_pero_cambialo
VAULT_KEY=64_chars_hex
```
 
para generar el VAULT_KEY:
```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```
 
---
 
## usuarios de prueba
 
| usuario | contraseña | rol |
|---|---|---|
| sender_001 | sender123 | sender |
| sender_002 | sender456 | sender |
| receiver_001 | receiver123 | receiver |
| receiver_002 | receiver456 | receiver |
| receiver_003 | receiver789 | receiver |
 
---
 
## deploy en ubuntu
 
```bash
sudo apt-get install -y nodejs
sudo npm install -g pm2
git clone https://github.com/Usuario/cerrojo.git
cd cerrojo && npm install
cp .env.example .env
pm2 start server.js --name cerrojo
```
 
 

# Plata · Gastos diarios

App web para ver y registrar tus gastos de cada día: total del día, calendario del mes, gasto por día con tu promedio y en qué se va la plata.

- Acceso con correo y contraseña (Supabase Auth) y token opcional de app autenticadora.
- Todo se cifra en el navegador con AES-256-GCM antes de guardarse. La llave se protege con la clave de cifrado del usuario (PBKDF2, 600.000 rondas); el servidor solo guarda texto cifrado.
- Cada tabla tiene seguridad por fila: cada usuario solo ve lo suyo.
- Los gastos que llegan del correo entran a `pending_imports` y la app los cifra al abrirse.
- La llave pública (publishable) de Supabase en `app.js` está hecha para ir en el navegador; no da acceso a datos sin iniciar sesión.

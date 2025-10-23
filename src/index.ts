import cookie from "@elysiajs/cookie";
import html from "@elysiajs/html";
import argon2 from "argon2";
import { Elysia, t } from "elysia";
import { db, type User } from "./db";
import qrcode from "qrcode";
import { authenticator } from "otplib";

const baseCss = `
<style>
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif, "Apple Color Emoji", "Segoe UI Emoji", "Segoe UI Symbol";
    background-color: #f4f7f6;
    color: #333;
    display: flex;
    justify-content: center;
    align-items: center;
    min-height: 100vh;
    margin: 0;
  }
  .container {
    background-color: #ffffff;
    padding: 40px;
    border-radius: 8px;
    box-shadow: 0 4px 12px rgba(0, 0, 0, 0.1);
    width: 100%;
    max-width: 400px;
    text-align: center;
  }
  h1, h2 {
    color: #1a1a1a;
    margin-bottom: 20px;
  }
  form {
    display: flex;
    flex-direction: column;
    gap: 15px;
    text-align: left;
  }
  label {
    font-weight: 600;
    display: block;
    margin-bottom: 5px;
  }
  input[type="text"], input[type="password"], input[type="number"] {
    width: 100%;
    padding: 10px;
    border: 1px solid #ccc;
    border-radius: 4px;
    box-sizing: border-box; /* Garante que o padding não aumente o tamanho total */
    margin-top: 5px;
  }
  button[type="submit"] {
    background-color: #007bff;
    color: white;
    padding: 12px;
    border: none;
    border-radius: 4px;
    cursor: pointer;
    font-size: 16px;
    font-weight: 700;
    transition: background-color 0.3s ease;
  }
  button[type="submit"]:hover {
    background-color: #0056b3;
  }
  a {
    color: #007bff;
    text-decoration: none;
    margin-top: 10px;
    display: block;
  }
  a:hover {
    text-decoration: underline;
  }
  img {
    margin: 20px auto;
    display: block;
    border: 1px solid #ddd;
    padding: 5px;
    border-radius: 4px;
  }
  p {
    margin-bottom: 15px;
    line-height: 1.5;
  }
</style>
`;

const app = new Elysia()
  .use(cookie())
  .use(html())
  .derive(({ cookie }) => {
    return {
      authUsername: cookie.auth?.value,
    };
  });

app.get("/", ({ authUsername, redirect }) => {
  if (!authUsername) {
    return redirect("/login");
  }

  return `
      <!DOCTYPE html>
      <html lang="pt-BR">
      <head>
        <meta charset="UTF-8">
        <title>Bem-vindo</title>
        ${baseCss}
      </head>
      <body>
        <div class="container">
          <h1>Bem-vindo, ${authUsername}!</h1>
          <p>Você está logado com sucesso usando Senha + MFA.</p>
          <a href="/logout">Sair</a>
        </div>
      </body>
      </html>
    `;
});

app.get(
  "/register",
  () => `
    <!DOCTYPE html>
    <html lang="pt-BR">
    <head>
      <meta charset="UTF-8">
      <title>Registrar</title>
      ${baseCss}
    </head>
    <body>
      <div class="container">
        <h2>Registrar Nova Conta</h2>
        <form method="POST" action="/register">
          <label>Usuário: <input name="username" type="text" /></label>
          <label>Senha: <input name="password" type="password" /></label>
          <button type="submit">Registrar</button>
        </form>
        <a href="/login">Já tem conta? Faça login</a>
      </div>
    </body>
    </html>
`,
);

app.post(
  "/register",
  async ({ body, set, redirect }) => {
    const { username, password } = body as Record<string, string>;

    if (!username || !password) {
      set.status = 400;
      return;
    }

    try {
      const password_hash = await argon2.hash(password);

      db.run("INSERT INTO users (username, password_hash) VALUES (?,?)", [
        username,
        password_hash,
      ]);

      return redirect("/login");
    } catch (err) {
      return;
    }
  },
  {
    body: t.Object({
      username: t.String(),
      password: t.String(),
    }),
  },
);

app.get(
  "/login",
  () => `
    <!DOCTYPE html>
    <html lang="pt-BR">
    <head>
      <meta charset="UTF-8">
      <title>Login</title>
      ${baseCss}
    </head>
    <body>
      <div class="container">
        <h2>Login</h2>
        <form method="POST" action="/login">
          <label>Usuário: <input name="username" type="text" /></label>
          <label>Senha: <input name="password" type="password" /></label>
          <button type="submit">Entrar</button>
        </form>
        <a href="/register">Não tem conta? Cadastre-se</a>
      </div>
    </body>
    </html>
`,
);

app.post(
  "/login",
  async ({ body, redirect, set }) => {
    const { username, password } = body as Record<string, string>;

    if (!username || !password) {
      return;
    }

    const user = db
      .query<User, [string]>("SELECT * FROM users WHERE username = ?")
      .get(username);

    if (!user) {
      return;
    }

    if (await argon2.verify(user.password_hash, password)) {
      set.cookie!.pendingUser = {
        value: user.username,
        httpOnly: true,
        maxAge: 300,
      };

      if (user.mfa_enabled) {
        return redirect("/verify-mfa");
      } else {
        return redirect("/setup-mfa");
      }
    } else {
      return;
    }
  },
  {
    body: t.Object({
      username: t.String(),
      password: t.String(),
    }),
  },
);

app.get("/setup-mfa", async ({ cookie, redirect, set }) => {
  const username = cookie.pendingUser?.value;

  if (!username) {
    return redirect("/login");
  }

  const secret = authenticator.generateSecret();

  set.cookie!.tempSecret = {
    value: secret,
    httpOnly: true,
    maxAge: 300,
  };

  const appName = "MeuMiniProjeto";
  const otpUri = authenticator.keyuri(username, appName, secret);

  const qrCodeDataUrl = await qrcode.toDataURL(otpUri);

  return `
    <!DOCTYPE html>
    <html lang="pt-BR">
    <head>
      <meta charset="UTF-8">
      <title>Configurar MFA</title>
      ${baseCss}
    </head>
    <body>
      <div class="container">
        <h2>Configurar Autenticação de Dois Fatores</h2>
        <p>Escaneie este <b>QRCode</b> com seu app autenticador:</p>
        <img src="${qrCodeDataUrl}" alt="QR Code para MFA">
        <p>Ou insira o código manualmente: <b>${secret}</b></p>

        <form method="POST" action="/setup-mfa">
          <label>Insira o código de 6 dígitos:
            <input name="code" maxlength="6" type="number" />
          </label>
          <button type="submit">Verificar e Ativar</button>
        </form>
        <a href="/logout">Cancelar</a>
      </div>
    </body>
    </html>
  `;
});

app.post("/setup-mfa", ({ body, cookie, redirect, set }) => {
  const { code } = body as { code: string };
  const username = cookie.pendingUser?.value;
  const secret = cookie.tempSecret?.value;

  if (!username || !secret) {
    return redirect("/login");
  }

  const isValid = authenticator.verify({ token: code, secret });

  if (isValid) {
    db.run(
      "UPDATE users SET mfa_secret = ?, mfa_enabled = 1 WHERE username = ?",
      [secret, username],
    );

    cookie.pendingUser?.remove();
    cookie.tempSecret?.remove();

    set.cookie!.auth = {
      value: username,
      httpOnly: true,
      path: "/",
    };

    return redirect("/");
  } else {
    return `
      <!DOCTYPE html>
      <html lang="pt-BR">
      <head>
        <meta charset="UTF-8">
        <title>Erro</title>
        ${baseCss}
      </head>
      <body>
        <div class="container" style="background-color: #ffe0e0; border: 1px solid #ff4d4d;">
          <h2>Erro de Verificação</h2>
          <p style="color: #ff4d4d; font-weight: bold;">Código inválido. Tente novamente.</p>
          <a href="/setup-mfa">Voltar</a>
        </div>
      </body>
      </html>
    `;
  }
});

app.get("/verify-mfa", ({ cookie, redirect }) => {
  if (!cookie.pendingUser?.value) {
    return redirect("/login");
  }

  return `
    <!DOCTYPE html>
    <html lang="pt-BR">
    <head>
      <meta charset="UTF-8">
      <title>Verificar MFA</title>
      ${baseCss}
    </head>
    <body>
      <div class="container">
        <h2>Verificação de Dois Fatores</h2>
        <form method="POST" action="/verify-mfa">
          <label>Insira o código de 6 dígitos do seu app:
            <input name="code" maxlength="6" type="number" />
          </label>
          <button type="submit">Verificar</button>
        </form>
        <a href="/logout">Cancelar</a>
      </div>
    </body>
    </html>
  `;
});

app.post("/verify-mfa", ({ body, cookie, redirect, set }) => {
  const { code } = body as { code: string };
  const username = cookie.pendingUser?.value;

  if (!username) {
    return redirect("/login");
  }

  const user = db
    .query<User, [string]>("SELECT * FROM users WHERE username = ?")
    .get(username);

  if (!user || !user.mfa_secret) {
    return;
  }

  const isValid = authenticator.verify({
    token: code,
    secret: user.mfa_secret,
  });

  if (isValid) {
    cookie.pendingUser?.remove();

    set.cookie!.auth = {
      value: username,
      httpOnly: true,
      path: "/",
    };

    return redirect("/");
  } else {
    return `
      <!DOCTYPE html>
      <html lang="pt-BR">
      <head>
        <meta charset="UTF-8">
        <title>Erro</title>
        ${baseCss}
      </head>
      <body>
        <div class="container" style="background-color: #ffe0e0; border: 1px solid #ff4d4d;">
          <h2>Erro de Verificação</h2>
          <p style="color: #ff4d4d; font-weight: bold;">Código MFA inválido.</p>
          <a href="/verify-mfa">Tentar Novamente</a>
        </div>
      </body>
      </html>
    `;
  }
});

app.get("/logout", ({ cookie, redirect }) => {
  cookie.auth?.remove();
  cookie.pendingUser?.remove();
  cookie.tempSecret?.remove();

  return redirect("/login");
});

app.listen(3000);

console.log(
  `🦊 Servidor rodando em http://${app.server?.hostname}:${app.server?.port}`,
);

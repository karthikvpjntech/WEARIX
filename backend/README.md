# WEARIX backend

The API for WEARIX, an AI-powered online fashion store. It is built with Python, FastAPI and MongoDB Atlas.

Customer login and admin login work today. Products, cart, orders, payments and the AI features are not built yet.

## What you need

- Windows with PowerShell
- Python 3.13
- A MongoDB Atlas account with a free cluster

## Set up

Run these commands one at a time in PowerShell.

1. Open the backend folder:

   ```powershell
   cd C:\karthik\Projects\WearIX\backend
   ```

2. Create the virtual environment:

   ```powershell
   py -3.13 -m venv .venv
   ```

3. Turn it on. Do this in every new PowerShell window:

   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```

4. Install the packages:

   ```powershell
   pip install -r requirements-dev.txt
   ```

5. If there is no `.env` file yet, create one from the example:

   ```powershell
   Copy-Item .env.example .env
   ```

6. Fill in `.env` as described below.

### Settings in `.env`

| Setting | Needed | What it is |
|---|---|---|
| `MONGODB_URI` | Yes | The connection string from Atlas: **Connect**, then **Drivers** |
| `JWT_SECRET` | Yes | A private key of at least 32 characters that signs login tokens |
| `MONGODB_DATABASE` | No | The database name. The default is `wearix` |
| `REQUIRE_STAFF_MFA` | No | `true` makes admins enter a 6-digit authenticator code. The default is `false` |

To create a `JWT_SECRET`:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

In Atlas, also create a database user and add your computer's IP address under **Network Access**.

Never share `.env` or add it to Git. It holds your database password.

## Start the server

```powershell
uvicorn app.main:app --reload
```

Keep the window open while you use the API. Press **Ctrl+C** to stop it, and restart it after you change `.env`.

- Swagger API page: http://localhost:8000/docs
- Database check: http://localhost:8000/health/db

## Create an admin

```powershell
python -m app.create_admin
```

It asks for a username, email, name and a password of at least 12 characters. The password stays hidden while you type, and only a hash of it is stored in the database.

## API list

| Method | Path | What it does | Needs sign-in |
|---|---|---|---|
| POST | `/api/v1/auth/register` | Create a customer account | No |
| POST | `/api/v1/auth/login` | Sign in | No |
| POST | `/api/v1/auth/refresh` | Get a new access token | Refresh token |
| POST | `/api/v1/auth/logout` | Sign out on this device | Refresh token |
| POST | `/api/v1/auth/logout-all` | Sign out on every device | Yes |
| GET | `/api/v1/users/me` | Show your own profile | Yes |
| GET | `/health` | Check that the server is running | No |
| GET | `/health/db` | Check the database connection | No |

Customers sign in with their email address in the `username` field. Admins can use their username or email.

### Test in Swagger

1. Run **POST /api/v1/auth/login** with your username and password.
2. Copy the `access_token` value from the reply, without the quotation marks.
3. Click **Authorize**, paste the token and confirm.
4. Run **GET /api/v1/users/me** to see your profile.
5. To test refresh, run **POST /api/v1/auth/refresh** with only `{}` as the request body.

### Tokens

- The access token lasts 15 minutes. Send it as `Authorization: Bearer <token>`.
- The refresh token lasts 30 days and changes on each use. Browsers keep it in a protected cookie, so the reply shows `null`.
- Mobile apps send the header `X-Client: mobile` to get the refresh token in the reply, then send it back as `refresh_token` in the request body.
- Five wrong passwords block sign-in to that account for up to 15 minutes.

## Run the tests

```powershell
pytest
```

This skips the tests that need MongoDB. To include them:

```powershell
$env:RUN_MONGO_TESTS = "1"; pytest
```

They use the cluster from `.env`, but in a temporary database that is deleted afterwards.

Code checks:

```powershell
ruff check .
```
```powershell
ruff format .
```
```powershell
mypy app tests
```

## Folders

```text
backend/
  app/
    main.py           Starts the app; health checks
    config.py         Reads the settings from .env
    errors.py         One format for all error replies
    create_admin.py   Creates an admin account
    auth/
      router.py       Login and profile APIs
      service.py      Login rules
      security.py     Password hashing and tokens
      totp.py         Authenticator codes
      store.py        Reads and writes MongoDB
      models.py       Request and reply formats
  tests/              Automated tests
  .env.example        Example settings
  requirements.txt      Packages the app needs
  requirements-dev.txt  The same, plus test tools
```

## Common problems

| Problem | What to do |
|---|---|
| The browser says "localhost refused to connect" | The server is not running. Start it and keep the window open |
| The server stops with a `jwt_secret` error | Add `JWT_SECRET` to `.env` |
| `/health/db` gives code 503 | Check `MONGODB_URI`, and that your current IP address is allowed in Atlas |
| "The DNS query name does not exist" | The cluster address has changed. Copy it again from Atlas |
| Login gives code 401 | The username or password is wrong |
| Login gives code 429 | Too many attempts. Wait up to 15 minutes |
| Refresh gives code 401 | Sign in again, then send only `{}` |

## Before launch

- Set `REQUIRE_STAFF_MFA=true`, and set up an authenticator for each admin. Admins created without one cannot sign in once it is on.
- Encrypt the authenticator keys stored in the database.
- Use a database user with fewer permissions than full admin.
- Use HTTPS, and start the server without `--reload`.
- Turn on database backups and error monitoring.

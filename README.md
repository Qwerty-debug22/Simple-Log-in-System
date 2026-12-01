# Simple Log in system

## Code map

- **Front end:** `index.html`
  - **HTML:** the login form, registration form, dashboard, and passkey dialog.
  - **CSS:** the `<style>` section in the document head; controls layout, colors, and dialog styling.
  - **Front-end JavaScript:** the `<script>` section at the bottom; handles form submissions and sends requests to `/api/auth`.
- **Back end:** `netlify/functions/auth.js`
  - A Netlify serverless function that handles login, passkey login, registration, password hashing, and failed-attempt tracking.
- **Database / RDBMS:** this project does **not** use an RDBMS or SQL database.
  - It stores application state as JSON in **Netlify Blobs**, using the store `ias_auth_store` and key `auth_state`.
  - The JSON contains user records and failed-login attempt data; it is not organized into relational tables.
- **Netlify routing and build settings:** `netlify.toml`
  - Publishes the project root and routes `/api/auth` to the serverless function.
- **Node.js dependency:** `package.json`
  - Declares `@netlify/blobs`, used by the backend to store application state.
- **JSON-file note:** `package.json` and `package-lock.json` cannot contain comments because JSON does not support comment syntax; this guide labels their purpose.

## Request flow

1. The browser renders the HTML and CSS from `index.html`.
2. Front-end JavaScript sends login, registration, or passkey requests to `/api/auth`.
3. Netlify redirects the request to `netlify/functions/auth.js`.
4. The function reads or updates the JSON state stored in Netlify Blobs and returns a JSON response.

# Password Generator

A cryptographically secure password generator built using HTML, Tailwind CSS, and Vanilla JavaScript.

## Features

- **CSPRNG:** Uses `crypto.getRandomValues()` with rejection sampling to avoid modulo bias.
- **Character Pool Guarantees:** Ensures at least one character from every selected character set is included.
- **Customizable Passwords:** Adjustable length (6–64 characters), uppercase, lowercase, numbers, symbols, and optional exclusion of ambiguous characters (`0`, `O`, `o`, `1`, `l`, `I`).
- **Entropy & Strength Meter:** Displays estimated password entropy in bits and a four-tier strength indicator.
- **Copy to Clipboard:** Easily copies generated passwords.
- **Password Visibility:** Toggle between visible and hidden passwords.
- **Session History:** Keeps the last five generated passwords in browser memory only. Passwords are not saved to disk.

## Technologies Used

- HTML5
- Tailwind CSS
- Vanilla JavaScript
- Web Crypto API

## Project Structure

```text
Password-Generator/
│
├── index.html
├── app.js
└── README.md
```

## Usage

1. Clone or download this repository.
2. Open `index.html` in a modern browser.

Alternatively, serve the project locally:

```powershell
npx serve .
```

## Security

- Passwords are generated locally in the browser.
- Uses the Web Crypto API for secure random number generation.
- No passwords are transmitted to an external server.
- Password history exists only during the current browser session.


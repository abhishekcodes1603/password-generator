# Password Generator

A cryptographically secure password generator built with vanilla JavaScript and styled with Tailwind CSS.

## Features
- **CSPRNG**: Uses `crypto.getRandomValues()` with rejection sampling to eliminate modulo bias.
- **Character Pool Guarantees**: Ensures at least one character from every selected set is included.
- **Customizable**: Adjustable length (6–64), uppercase, lowercase, numbers, symbols, and optional exclusion of ambiguous look-alike characters (`0`, `O`, `o`, `1`, `l`, `I`).
- **Entropy & Strength Meter**: Displays estimated entropy in bits and a 4-tier strength bar.
- **Session History**: Keeps the last 5 generated passwords in memory only (never stored on disk).

## Usage
Open `index.html` directly in any modern browser, or serve the folder locally:

```powershell
npx serve .
```

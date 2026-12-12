---
description: Build Ella eSIM, start it, and log in to its UI.
---

# Run Ella eSIM for the First Time

In this tutorial, you build Ella eSIM from source, start it, and create its first user.

## Prerequisites

- A Linux machine with Go 1.27, Node.js 24 and Git.

## 1. Build Ella eSIM

Clone the repository and build the UI and the binary:

```sh
git clone https://github.com/ellanetworks/esim.git
cd esim
npm ci --prefix ui
npm run build --prefix ui
go build -o esim ./cmd/esim
```

The `esim` binary is in the current directory.

## 2. Start Ella eSIM

```sh
./esim --config esim.yaml
```

Ella eSIM logs a line that ends with:

```
"msg":"esim started","version":"v0.0.1","revision":"","api":"0.0.0.0:5040","tls":false,"db":"esim.db"}
```

## 3. Create the first user

Open `http://localhost:5040` in a browser. The **Initialize Ella eSIM** page opens.

Enter an email address and a password of at least 8 characters, then select **Create**.

The Dashboard opens, with you logged in as an Admin.

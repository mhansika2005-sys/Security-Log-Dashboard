const express = require("express");
const multer = require("multer");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = 3000;

app.use(express.static("public"));

const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, "uploads/");
    },
    filename: (req, file, cb) => {
        cb(null, file.originalname);
    }
});

const upload = multer({ storage });

app.post("/upload", upload.single("logfile"), (req, res) => {

    const filePath = path.join(__dirname, "uploads", req.file.originalname);

    fs.readFile(filePath, "utf8", (err, data) => {

        if (err) {
            return res.send("Error reading file");
        }

        const failedLogins =
            (data.match(/LOGIN_FAILED/g) || []).length;
            const successfulLogins =
    (data.match(/LOGIN_SUCCESS/g) || []).length;

let threatsDetected = 0;

if (failedLogins >= 5) {
    threatsDetected = 1;
}

       let message = `
<!DOCTYPE html>
<html>
<head>
<title>Security Dashboard</title>
<style>
body{
    font-family: Arial, sans-serif;
    background:#f4f4f4;
    padding:30px;
}
.card{
    background:white;
    padding:20px;
    border-radius:10px;
    box-shadow:0 0 10px rgba(0,0,0,0.1);
    max-width:700px;
    margin:auto;
}
table{
    width:100%;
    border-collapse:collapse;
}
th,td{
    border:1px solid #ddd;
    padding:10px;
    text-align:left;
}
th{
    background:#f0f0f0;
}
.high{
    color:red;
    font-weight:bold;
}
</style>
</head>
<body>

<div class="card">
<h1>Security Dashboard</h1>

<table>
<tr>
<th>Metric</th>
<th>Value</th>
</tr>

<tr>
<td>Successful Logins</td>
<td>${successfulLogins}</td>
</tr>

<tr>
<td>Failed Logins</td>
<td>${failedLogins}</td>
</tr>

<tr>
<td>Threats Detected</td>
<td>${threatsDetected}</td>
</tr>

</table>
<br>
`;

        if (failedLogins >= 5) {
           message += `
<p class="high">
⚠ Possible Brute Force Attack Detected
</p>

<p>
Severity: HIGH
</p>
`;
        }

message += `
</div>
</body>
</html>
`; 
res.send(message);
    });
});

app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
});

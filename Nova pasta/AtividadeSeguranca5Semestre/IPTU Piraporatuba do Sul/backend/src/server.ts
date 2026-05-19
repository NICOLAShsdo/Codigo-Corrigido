import express from "express";
import cors from "cors";
import cookieParser from "cookie-parser";
import dotenv from "dotenv";
import rateLimit from "express-rate-limit";

import userRoutes from "./routes/usuarioRoutes";
import commentRoutes from "./routes/comentarioRoutes";
import hackerMalvadao from "./routes/hackerMalvadaoRoutes";

dotenv.config();

const app = express();

const jwtSecret = process.env.JWT_SECRET;

if (!jwtSecret) {
    throw new Error("JWT_SECRET não configurado");
}

(global as any).segredoJwt = jwtSecret;

app.disable("x-powered-by");

app.use(cookieParser());

app.use(cors({
    origin: process.env.FRONTEND_URL || "http://localhost:5173",
    credentials: true,
    methods: ["GET", "POST", "PUT", "DELETE"],
    allowedHeaders: [
        "Content-Type",
        "Authorization"
    ]
}));


// ================= RATE LIMIT =================

const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
        erro: "Muitas tentativas de login. Tente novamente mais tarde."
    }
});

const cadastroLimiter = rateLimit({
    windowMs: 10 * 60 * 1000,
    max: 5,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
        erro: "Muitos cadastros realizados."
    }
});

const comentarioLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 20,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
        erro: "Muitos comentários enviados."
    }
});

const apiLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 100,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
        erro: "Muitas requisições."
    }
});

const codigoLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 20,
    standardHeaders: true,
    legacyHeaders: false
});

const hackerLimiter = rateLimit({
    windowMs: 5 * 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false
});


// ================= BODY LIMIT =================

app.use(express.json({
    limit: "100kb"
}));

app.use(express.urlencoded({
    extended: true,
    limit: "50kb"
}));


// ================= CSRF =================

app.use((req, res, next) => {

    const rotasProtegidas = [
        "POST",
        "PUT",
        "PATCH",
        "DELETE"
    ];

    if (!rotasProtegidas.includes(req.method)) {
        return next();
    }

    const origin = req.headers.origin;

    const origemPermitida =
        process.env.FRONTEND_URL ||
        "http://localhost:5173";

    if (origin && origin !== origemPermitida) {

        return res.status(403).json({
            erro: "Origem não permitida"
        });

    }

    next();

});


// ================= RATE LIMIT ROTAS =================

app.use("/usuario/login", loginLimiter);

app.use("/usuario/novo-login", cadastroLimiter);

app.use("/comentario", comentarioLimiter);

app.use("/usuario/codigo-qr-ou-barra", codigoLimiter);

app.use(
    "/hacker-malvadao/dados-roubados",
    hackerLimiter
);

app.use(
    "/usuario/atualizar-iptu",
    apiLimiter
);

app.use("/usuario", apiLimiter);


// ================= ROTAS =================

app.use("/usuario", userRoutes);

app.use("/comentario", commentRoutes);

app.use("/hacker-malvadao", hackerMalvadao);


const PORT =
    Number(process.env.PORT) || 3001;

app.listen(PORT, () => {

    console.log(
        `Servidor rodando na porta ${PORT}`
    );

});
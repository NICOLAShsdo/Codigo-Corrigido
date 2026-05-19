import { Request, Response } from "express";
import db from "../database";
import jwt from "jsonwebtoken";
import bcrypt from "bcrypt";
import ValidarToken from "../Services/jwtServices";
import { RetornoPayload } from "../Tipos/retornoPayload";

const SALT_ROUNDS = 12;

function obterToken(req: Request) {
  const bearer = req.headers.authorization?.replace("Bearer ", "");
  const cookie = req.cookies?.token;

  return bearer || cookie;
}

export const usuarioLogado = async (req: Request, res: Response) => {
  const token = obterToken(req);

  if (!token) {
    return res.status(401).json({
      success: false,
      message: "Token ausente"
    });
  }

  const payload = ValidarToken(token) as RetornoPayload | null;

  if (!payload) {
    return res.status(401).json({
      success: false,
      message: "Token inválido"
    });
  }

  return res.json({
    success: true,
    user: payload
  });
};

export const login = async (req: Request, res: Response) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({
      success: false
    });
  }

  const result = await db.query(
    `
    SELECT
      id,
      email,
      senha,
      nome,
      tipo_usuario_id
    FROM usuario
    WHERE email=$1
    `,
    [email]
  );

  if (result.rowCount === 0) {
    return res.status(401).json({
      success: false,
      message: "Credenciais inválidas"
    });
  }

  const usuario = result.rows[0];

  const senhaValida = await bcrypt.compare(password, usuario.senha);

  if (!senhaValida) {
    return res.status(401).json({
      success: false,
      message: "Credenciais inválidas"
    });
  }

  const token = jwt.sign(
    {
      id: usuario.id,
      email: usuario.email,
      nome: usuario.nome,
      tipo: usuario.tipo_usuario_id
    },
    (global as any).segredoJwt,
    {
      expiresIn: "1h"
    }
  );

  res.cookie("token", token, {
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.NODE_ENV === "production",
    maxAge: 3600000,
    path: "/"
  });

  return res.json({
    success: true
  });
};

export const novoLogin = async (req: Request, res: Response) => {
  const { email, password, nome } = req.body;

  if (!email || !password || !nome) {
    return res.status(400).json({
      success: false
    });
  }

  const existe = await db.query(
    `
    SELECT id
    FROM usuario
    WHERE email=$1
    `,
    [email]
  );

  if (existe.rowCount) {
    return res.status(409).json({
      success: false,
      message: "Email já existe"
    });
  }

  const senhaHash = await bcrypt.hash(password, SALT_ROUNDS);

  const result = await db.query(
    `
    INSERT INTO usuario(email, senha, nome, tipo_usuario_id)
    VALUES($1, $2, $3, 3)
    RETURNING id, email, nome, tipo_usuario_id
    `,
    [email, senhaHash, nome]
  );

  const usuario = result.rows[0];

  const token = jwt.sign(
    {
      id: usuario.id,
      email: usuario.email,
      nome: usuario.nome,
      tipo: usuario.tipo_usuario_id
    },
    (global as any).segredoJwt,
    {
      expiresIn: "1h"
    }
  );

  res.cookie("token", token, {
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.NODE_ENV === "production",
    maxAge: 3600000,
    path: "/"
  });

  return res.json({
    success: true
  });
};

export const atualizarIptu = async (req: Request, res: Response) => {
  const token = obterToken(req);

  if (!token) {
    return res.status(401).json({
      success: false
    });
  }

  const payload = ValidarToken(token) as RetornoPayload | null;

  if (!payload) {
    return res.status(401).json({
      success: false
    });
  }

  if (payload.tipo !== 1 && payload.tipo !== 2) {
    return res.status(403).json({
      success: false,
      message: "Sem permissão"
    });
  }

  const { usuarioId, novoValor } = req.body;

  if (!usuarioId || !novoValor) {
    return res.status(400).json({
      success: false
    });
  }

  try {
    await db.query(
      `
      UPDATE iptu
      SET valor=$1
      WHERE usuario_id=$2
      `,
      [novoValor, usuarioId]
    );

    return res.json({
      success: true
    });
  } catch {
    return res.status(500).json({
      success: false
    });
  }
};

export const getIptus = async (req: Request, res: Response) => {
  const token = obterToken(req);

  if (!token) {
    return res.status(401).json({
      success: false
    });
  }

  const payload = ValidarToken(token) as RetornoPayload | null;

  if (!payload) {
    return res.status(401).json({
      success: false
    });
  }

  if (payload.tipo !== 1 && payload.tipo !== 2) {
    return res.status(403).json({
      success: false
    });
  }

  const limite = Math.min(Number(req.query.limite) || 20, 100);
  const pagina = Number(req.query.pagina) || 1;
  const offset = (pagina - 1) * limite;

  const result = await db.query(
    `
    SELECT *
    FROM iptu
    LIMIT $1
    OFFSET $2
    `,
    [limite, offset]
  );

  return res.json({
    iptu: result.rows
  });
};
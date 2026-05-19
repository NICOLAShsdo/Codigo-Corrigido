import { Router } from "express";
import {
  login,
  novoLogin,
  usuarioLogado,
  atualizarIptu,
  getIptus
} from "../controllers/usuarioController";

const router = Router();

router.post("/login", login);
router.post("/novo-login", novoLogin);
router.get("/usuario-logado", usuarioLogado);
router.get("/iptus", getIptus);
router.put("/atualizar-iptu", atualizarIptu);

export default router;
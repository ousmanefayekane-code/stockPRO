"""Serveur de licences StockPro : logique métier (clés, abonnements, signatures, SQLite).

Ce dossier est autonome : il ne dépend que de la bibliothèque standard Python et peut
être déployé tel quel sur un serveur (VPS, PC avec tunnel…). Voir GUIDE_LICENCES.md.
"""
from __future__ import annotations

import gc
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
from datetime import date, datetime, timedelta
from pathlib import Path

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
LONGUEUR_CLE = 16
MESSAGES_DEFAUT = {
    "suspendu": "Votre abonnement est temporairement suspendu. Merci de contacter votre fournisseur.",
    "expire": "Votre abonnement a expiré. Merci de le renouveler auprès de votre fournisseur.",
}
ITERATIONS_PBKDF2 = 240_000


# ===== Utilitaires (identiques côté client : stock/licensing.py) =============


def normaliser_cle(saisie: str) -> str | None:
    brut = "".join(c for c in (saisie or "").upper() if c.isalnum())
    if not brut.startswith("SP"):
        return None
    reste = brut[2:]
    if len(reste) != LONGUEUR_CLE or any(c not in ALPHABET for c in reste):
        return None
    groupes = "-".join(reste[i:i + 4] for i in range(0, LONGUEUR_CLE, 4))
    return f"SP-{groupes}"


def generer_cle() -> str:
    reste = "".join(secrets.choice(ALPHABET) for _ in range(LONGUEUR_CLE))
    return normaliser_cle("SP" + reste)


def _canonique(donnees: dict) -> bytes:
    return json.dumps(donnees, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def signer_donnees(donnees: dict, cle: str) -> str:
    secret = normaliser_cle(cle) or cle
    return hmac.new(secret.encode("utf-8"), _canonique(donnees), hashlib.sha256).hexdigest()


def signature_valide(donnees, signature, cle: str) -> bool:
    if not isinstance(donnees, dict) or not isinstance(signature, str):
        return False
    return hmac.compare_digest(signer_donnees(donnees, cle), signature)


def ajouter_mois(depart: date, mois: int) -> date:
    """Ajoute ``mois`` mois à une date (gère les fins de mois : 31/01 + 1 mois = 28/02)."""
    total = depart.year * 12 + (depart.month - 1) + int(mois)
    annee, index = divmod(total, 12)
    mois_cible = index + 1
    if mois_cible == 12:
        dernier_jour = 31
    else:
        dernier_jour = (date(annee, mois_cible + 1, 1) - timedelta(days=1)).day
    return date(annee, mois_cible, min(depart.day, dernier_jour))


def hacher_mot_de_passe(mot_de_passe: str, sel: str | None = None) -> str:
    sel = sel or secrets.token_hex(16)
    empreinte = hashlib.pbkdf2_hmac("sha256", mot_de_passe.encode("utf-8"), bytes.fromhex(sel), ITERATIONS_PBKDF2)
    return f"pbkdf2_sha256${ITERATIONS_PBKDF2}${sel}${empreinte.hex()}"


def verifier_mot_de_passe(mot_de_passe: str, stocke: str) -> bool:
    try:
        algorithme, iterations, sel, empreinte = stocke.split("$")
        if algorithme != "pbkdf2_sha256":
            return False
        calcule = hashlib.pbkdf2_hmac(
            "sha256", mot_de_passe.encode("utf-8"), bytes.fromhex(sel), int(iterations)
        ).hex()
        return hmac.compare_digest(calcule, empreinte)
    except (ValueError, AttributeError):
        return False


def date_fr(valeur: str | None) -> str:
    try:
        return date.fromisoformat(str(valeur)).strftime("%d/%m/%Y")
    except (ValueError, TypeError):
        return "—"


def horodatage_fr(valeur: str | None) -> str:
    """« 2026-12-23 16:30:00 » → « 23/12/2026 à 16:30 »."""
    if not valeur:
        return "—"
    try:
        return datetime.strptime(str(valeur)[:19], "%Y-%m-%d %H:%M:%S").strftime("%d/%m/%Y à %H:%M")
    except ValueError:
        return str(valeur)


# ===== Base de données des licences ==========================================


class BaseLicences:
    """Stocke les clients, leurs clés, paiements, appareils et journal d'activité."""

    def __init__(self, chemin_db, aujourd_hui=None, mot_de_passe_admin: str | None = None,
                 utilisateur_admin: str = "admin"):
        self.chemin = Path(chemin_db)
        self.chemin.parent.mkdir(parents=True, exist_ok=True)
        self._aujourd_hui = aujourd_hui or date.today
        self._local = threading.local()
        self._connexions: set[sqlite3.Connection] = set()
        self._verrou_connexions = threading.Lock()
        self._init_schema()
        self._init_parametres(mot_de_passe_admin, utilisateur_admin)

    # ----- accès base -----------------------------------------------------

    def _db(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(str(self.chemin), timeout=15)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            self._local.conn = conn
            with self._verrou_connexions:
                self._connexions.add(conn)
        return conn

    def fermer(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            self._local.conn = None
            with self._verrou_connexions:
                self._connexions.discard(conn)
            try:
                conn.close()
            except sqlite3.Error:
                pass

    def fermer_tout(self) -> None:
        """Ferme toutes les connexions (y compris celles des threads du serveur HTTP)."""
        with self._verrou_connexions:
            connexions = list(self._connexions)
            self._connexions.clear()
        for conn in connexions:
            try:
                conn.close()
            except sqlite3.Error:
                pass
        self._local = threading.local()
        # Les connexions sqlite3 restent parfois retenues par des cycles de références :
        # un ramassage explicite libère les fichiers dès que possible (utile sous Windows).
        gc.collect()

    def _init_schema(self) -> None:
        conn = sqlite3.connect(str(self.chemin), timeout=15)
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS clients (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    nom TEXT NOT NULL,
                    entreprise TEXT NOT NULL DEFAULT '',
                    telephone TEXT NOT NULL DEFAULT '',
                    email TEXT NOT NULL DEFAULT '',
                    cle TEXT NOT NULL UNIQUE,
                    statut TEXT NOT NULL DEFAULT 'actif',
                    date_expiration TEXT NOT NULL,
                    message TEXT NOT NULL DEFAULT '',
                    notes TEXT NOT NULL DEFAULT '',
                    appareil_id TEXT NOT NULL DEFAULT '',
                    appareil_nom TEXT NOT NULL DEFAULT '',
                    date_activation TEXT NOT NULL DEFAULT '',
                    derniere_verification TEXT NOT NULL DEFAULT '',
                    derniere_version TEXT NOT NULL DEFAULT '',
                    derniere_ip TEXT NOT NULL DEFAULT '',
                    date_creation TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS paiements (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
                    date TEXT NOT NULL,
                    montant REAL NOT NULL DEFAULT 0,
                    mois INTEGER NOT NULL DEFAULT 0,
                    note TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS journal (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    date TEXT NOT NULL,
                    client_id INTEGER,
                    client_nom TEXT NOT NULL DEFAULT '',
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS parametres (
                    cle TEXT PRIMARY KEY,
                    valeur TEXT NOT NULL
                );
                """
            )
            conn.commit()
        finally:
            conn.close()

    def _init_parametres(self, mot_de_passe_admin: str | None, utilisateur_admin: str) -> None:
        conn = self._db()
        defaut = lambda c: conn.execute("SELECT valeur FROM parametres WHERE cle = ?", (c,)).fetchone()
        if defaut("admin_user") is None:
            conn.execute("INSERT INTO parametres (cle, valeur) VALUES ('admin_user', ?)", (utilisateur_admin,))
        if defaut("admin_pass") is None:
            mdp = mot_de_passe_admin or os.environ.get("LICENCE_ADMIN_PASSWORD") or "admin"
            conn.execute("INSERT INTO parametres (cle, valeur) VALUES ('admin_pass', ?)", (hacher_mot_de_passe(mdp),))
        conn.commit()

    def _parametre(self, cle: str, defaut: str = "") -> str:
        ligne = self._db().execute("SELECT valeur FROM parametres WHERE cle = ?", (cle,)).fetchone()
        return ligne["valeur"] if ligne else defaut

    def _definir_parametre(self, cle: str, valeur: str) -> None:
        conn = self._db()
        conn.execute(
            "INSERT INTO parametres (cle, valeur) VALUES (?, ?) "
            "ON CONFLICT(cle) DO UPDATE SET valeur = excluded.valeur",
            (cle, valeur),
        )
        conn.commit()

    # ----- temps ----------------------------------------------------------

    def aujourd_hui(self) -> date:
        return self._aujourd_hui()

    @staticmethod
    def _maintenant() -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # ----- administration du serveur --------------------------------------

    def nom_admin(self) -> str:
        return self._parametre("admin_user", "admin")

    def verifier_admin(self, utilisateur: str, mot_de_passe: str) -> bool:
        if not hmac.compare_digest((utilisateur or "").strip(), self.nom_admin()):
            return False
        return verifier_mot_de_passe(mot_de_passe or "", self._parametre("admin_pass"))

    def mot_de_passe_par_defaut(self) -> bool:
        return verifier_mot_de_passe("admin", self._parametre("admin_pass"))

    def definir_mot_de_passe_admin(self, nouveau: str) -> None:
        self._definir_parametre("admin_pass", hacher_mot_de_passe(nouveau))

    # ----- journal --------------------------------------------------------

    def _journaliser(self, action: str, detail: str = "", client_id: int | None = None, client_nom: str = "") -> None:
        conn = self._db()
        conn.execute(
            "INSERT INTO journal (date, client_id, client_nom, action, detail) VALUES (?, ?, ?, ?, ?)",
            (self._maintenant(), client_id, client_nom or "", action, detail or ""),
        )
        conn.commit()

    def journal(self, limite: int = 200) -> list[dict]:
        lignes = self._db().execute(
            "SELECT * FROM journal ORDER BY id DESC LIMIT ?", (int(limite),)
        ).fetchall()
        return [dict(l) for l in lignes]

    # ----- statut et enrichissement ---------------------------------------

    def statut_effectif(self, client) -> str:
        if client["statut"] == "suspendu":
            return "suspendu"
        try:
            expiration = date.fromisoformat(client["date_expiration"])
        except ValueError:
            return "expire"
        return "expire" if self.aujourd_hui() > expiration else "actif"

    @staticmethod
    def nom_complet(client) -> str:
        nom = (client["nom"] or "").strip()
        entreprise = (client["entreprise"] or "").strip()
        if entreprise and entreprise.lower() != nom.lower():
            return f"{nom} — {entreprise}"
        return nom or "Client"

    def _enrichir(self, client) -> dict:
        c = dict(client)
        statut = self.statut_effectif(c)
        c["statut_effectif"] = statut
        try:
            jours = (date.fromisoformat(c["date_expiration"]) - self.aujourd_hui()).days
        except ValueError:
            jours = -9999
        c["jours_restants"] = jours
        c["nom_complet"] = self.nom_complet(c)
        en_ligne = False
        if c.get("derniere_verification"):
            try:
                dt = datetime.strptime(c["derniere_verification"][:19], "%Y-%m-%d %H:%M:%S")
                en_ligne = datetime.now() - dt <= timedelta(hours=24)
            except ValueError:
                en_ligne = False
        c["en_ligne"] = en_ligne
        conn = self._db()
        dernier = conn.execute(
            "SELECT * FROM paiements WHERE client_id = ? ORDER BY date DESC, id DESC LIMIT 1", (c["id"],)
        ).fetchone()
        c["dernier_paiement"] = dict(dernier) if dernier else None
        total = conn.execute(
            "SELECT COALESCE(SUM(montant), 0) AS total FROM paiements WHERE client_id = ?", (c["id"],)
        ).fetchone()
        c["total_paye"] = float(total["total"]) if total else 0.0
        return c

    # ----- CRUD clients ---------------------------------------------------

    def obtenir_client(self, client_id: int) -> dict | None:
        ligne = self._db().execute("SELECT * FROM clients WHERE id = ?", (int(client_id),)).fetchone()
        return self._enrichir(ligne) if ligne else None

    def obtenir_par_cle(self, cle: str) -> dict | None:
        propre = normaliser_cle(cle)
        if not propre:
            return None
        ligne = self._db().execute("SELECT * FROM clients WHERE cle = ?", (propre,)).fetchone()
        return self._enrichir(ligne) if ligne else None

    def creer_client(self, nom: str, entreprise: str = "", telephone: str = "", email: str = "", mois: int = 1,
                     date_expiration: str | None = None, message: str = "", notes: str = "") -> dict:
        nom = (nom or "").strip()
        if not nom:
            raise ValueError("Le nom du client est obligatoire.")
        conn = self._db()
        cle = generer_cle()
        while conn.execute("SELECT 1 FROM clients WHERE cle = ?", (cle,)).fetchone():
            cle = generer_cle()
        if date_expiration:
            expiration = date.fromisoformat(date_expiration).isoformat()
        else:
            expiration = ajouter_mois(self.aujourd_hui(), max(1, int(mois or 1))).isoformat()
        curseur = conn.execute(
            "INSERT INTO clients (nom, entreprise, telephone, email, cle, statut, date_expiration, message, notes, "
            "date_creation) VALUES (?, ?, ?, ?, ?, 'actif', ?, ?, ?, ?)",
            (nom, (entreprise or "").strip(), (telephone or "").strip(), (email or "").strip(), cle, expiration,
             (message or "").strip(), (notes or "").strip(), self._maintenant()),
        )
        conn.commit()
        client_id = int(curseur.lastrowid)
        self._journaliser("Création", f"Abonnement jusqu'au {date_fr(expiration)}", client_id, nom)
        return self.obtenir_client(client_id)

    def modifier_client(self, client_id: int, nom: str, entreprise: str, telephone: str, email: str,
                        date_expiration: str, message: str = "", notes: str = "") -> dict | None:
        client = self.obtenir_client(client_id)
        if client is None:
            return None
        nom = (nom or "").strip()
        if not nom:
            raise ValueError("Le nom du client est obligatoire.")
        expiration = date.fromisoformat(date_expiration).isoformat()
        conn = self._db()
        conn.execute(
            "UPDATE clients SET nom = ?, entreprise = ?, telephone = ?, email = ?, date_expiration = ?, message = ?, "
            "notes = ? WHERE id = ?",
            (nom, (entreprise or "").strip(), (telephone or "").strip(), (email or "").strip(), expiration,
             (message or "").strip(), (notes or "").strip(), int(client_id)),
        )
        conn.commit()
        details = []
        if expiration != client["date_expiration"]:
            details.append(f"expiration {date_fr(client['date_expiration'])} → {date_fr(expiration)}")
        self._journaliser("Modification", ", ".join(details) or "Fiche mise à jour", client_id, nom)
        return self.obtenir_client(client_id)

    def enregistrer_paiement(self, client_id: int, montant: float, mois: int, note: str = "",
                             prolonger: bool = True, reactiver: bool = True) -> dict | None:
        client = self.obtenir_client(client_id)
        if client is None:
            return None
        montant = max(0.0, float(montant or 0))
        mois = max(0, int(mois or 0))
        aujourd_hui = self.aujourd_hui()
        nouvelle_expiration = client["date_expiration"]
        if prolonger and mois > 0:
            try:
                depart = max(aujourd_hui, date.fromisoformat(client["date_expiration"]))
            except ValueError:
                depart = aujourd_hui
            nouvelle_expiration = ajouter_mois(depart, mois).isoformat()
        nouveau_statut = client["statut"]
        if reactiver and client["statut"] == "suspendu":
            nouveau_statut = "actif"
        conn = self._db()
        conn.execute(
            "INSERT INTO paiements (client_id, date, montant, mois, note) VALUES (?, ?, ?, ?, ?)",
            (int(client_id), aujourd_hui.isoformat(), montant, mois, (note or "").strip()),
        )
        conn.execute(
            "UPDATE clients SET date_expiration = ?, statut = ? WHERE id = ?",
            (nouvelle_expiration, nouveau_statut, int(client_id)),
        )
        conn.commit()
        morceaux = [f"{montant:.2f}".rstrip("0").rstrip(".")]
        if mois:
            morceaux.append(f"{mois} mois")
        if prolonger and mois > 0:
            morceaux.append(f"→ expiration {date_fr(nouvelle_expiration)}")
        if nouveau_statut != client["statut"]:
            morceaux.append("client réactivé")
        self._journaliser("Paiement", " ".join(morceaux), int(client_id), client["nom"])
        return self.obtenir_client(client_id)

    def suspendre(self, client_id: int, message: str | None = None) -> dict | None:
        client = self.obtenir_client(client_id)
        if client is None:
            return None
        conn = self._db()
        if message is None:
            conn.execute("UPDATE clients SET statut = 'suspendu' WHERE id = ?", (int(client_id),))
        else:
            conn.execute(
                "UPDATE clients SET statut = 'suspendu', message = ? WHERE id = ?",
                ((message or "").strip(), int(client_id)),
            )
        conn.commit()
        self._journaliser("Suspension", "Accès bloqué pour le client", int(client_id), client["nom"])
        return self.obtenir_client(client_id)

    def reactiver(self, client_id: int, message: str | None = None) -> dict | None:
        client = self.obtenir_client(client_id)
        if client is None:
            return None
        conn = self._db()
        if message is None:
            conn.execute("UPDATE clients SET statut = 'actif' WHERE id = ?", (int(client_id),))
        else:
            conn.execute(
                "UPDATE clients SET statut = 'actif', message = ? WHERE id = ?",
                ((message or "").strip(), int(client_id)),
            )
        conn.commit()
        self._journaliser("Réactivation", "Accès rétabli", int(client_id), client["nom"])
        return self.obtenir_client(client_id)

    def liberer_appareil(self, client_id: int) -> dict | None:
        client = self.obtenir_client(client_id)
        if client is None:
            return None
        conn = self._db()
        conn.execute(
            "UPDATE clients SET appareil_id = '', appareil_nom = '', date_activation = '' WHERE id = ?",
            (int(client_id),),
        )
        conn.commit()
        detail = f"Appareil précédent : {client['appareil_nom'] or client['appareil_id'] or '—'}"
        self._journaliser("Appareil libéré", detail, int(client_id), client["nom"])
        return self.obtenir_client(client_id)

    def supprimer_client(self, client_id: int) -> bool:
        client = self.obtenir_client(client_id)
        if client is None:
            return False
        conn = self._db()
        conn.execute("DELETE FROM clients WHERE id = ?", (int(client_id),))
        conn.commit()
        self._journaliser("Suppression", f"Client supprimé (clé {client['cle']})", None, client["nom"])
        return True

    def paiements(self, client_id: int) -> list[dict]:
        lignes = self._db().execute(
            "SELECT * FROM paiements WHERE client_id = ? ORDER BY date DESC, id DESC", (int(client_id),)
        ).fetchall()
        return [dict(l) for l in lignes]

    def journal_client(self, client_id: int, limite: int = 50) -> list[dict]:
        lignes = self._db().execute(
            "SELECT * FROM journal WHERE client_id = ? ORDER BY id DESC LIMIT ?", (int(client_id), int(limite))
        ).fetchall()
        return [dict(l) for l in lignes]

    def lister_clients(self, recherche: str = "", filtre: str = "tous") -> list[dict]:
        lignes = self._db().execute("SELECT * FROM clients").fetchall()
        clients = [self._enrichir(l) for l in lignes]
        recherche = (recherche or "").strip().lower()
        if recherche:
            def correspond(c):
                cible = " ".join([
                    c["nom"], c["entreprise"], c["cle"], c["telephone"], c["email"], c["appareil_nom"],
                    c["appareil_id"],
                ]).lower()
                return recherche in cible
            clients = [c for c in clients if correspond(c)]
        filtre = (filtre or "tous").lower()
        if filtre == "actifs":
            clients = [c for c in clients if c["statut_effectif"] == "actif"]
        elif filtre == "expires":
            clients = [c for c in clients if c["statut_effectif"] == "expire"]
        elif filtre == "suspendus":
            clients = [c for c in clients if c["statut_effectif"] == "suspendu"]
        elif filtre == "non_actives":
            clients = [c for c in clients if not c["appareil_id"]]
        elif filtre == "en_ligne":
            clients = [c for c in clients if c["en_ligne"]]
        priorite = {"suspendu": 0, "expire": 1, "actif": 2}
        clients.sort(key=lambda c: (priorite.get(c["statut_effectif"], 3), c["nom"].lower()))
        return clients

    def statistiques(self) -> dict:
        clients = [self._enrichir(l) for l in self._db().execute("SELECT * FROM clients").fetchall()]
        stats = {
            "total": len(clients),
            "actifs": sum(1 for c in clients if c["statut_effectif"] == "actif"),
            "expires": sum(1 for c in clients if c["statut_effectif"] == "expire"),
            "suspendus": sum(1 for c in clients if c["statut_effectif"] == "suspendu"),
            "non_actives": sum(1 for c in clients if not c["appareil_id"]),
            "en_ligne": sum(1 for c in clients if c["en_ligne"]),
            "expire_bientot": sum(
                1 for c in clients if c["statut_effectif"] == "actif" and 0 <= c["jours_restants"] <= 7
            ),
        }
        return stats

    # ----- API pour les logiciels clients ---------------------------------

    def _charge_utile(self, client) -> dict:
        return {
            "statut": self.statut_effectif(client),
            "client": self.nom_complet(client),
            "expiration": client["date_expiration"],
            "message": client["message"] or "",
            "appareil": client["appareil_id"] or "",
            "date_serveur": datetime.now().isoformat(timespec="seconds"),
            "version": 1,
        }

    def _reponse_signee(self, client) -> dict:
        charge = self._charge_utile(client)
        return {"donnees": charge, "signature": signer_donnees(charge, client["cle"])}

    def _lieu(self, ip: str) -> str:
        return (ip or "").strip()[:64]

    def _enregistrer_activite(self, client_id: int, appareil: str, appareil_nom: str, version: str, ip: str) -> None:
        conn = self._db()
        conn.execute(
            "UPDATE clients SET derniere_verification = ?, derniere_version = ?, derniere_ip = ? WHERE id = ?",
            (self._maintenant(), (version or "")[:20], self._lieu(ip), int(client_id)),
        )
        conn.commit()

    def repondre_activation(self, cle_saisie: str, appareil: str, appareil_nom: str = "", version: str = "",
                            ip: str = "") -> tuple[int, dict]:
        """POST /api/activer : lie la clé à l'appareil (si ce n'est pas déjà fait) et renvoie l'état signé."""
        cle = normaliser_cle(cle_saisie)
        if not cle:
            return 400, {"erreur": "Clé d'activation invalide."}
        client = self.obtenir_par_cle(cle)
        if client is None:
            return 404, {"erreur": "Clé d'activation inconnue. Vérifiez la saisie ou contactez votre fournisseur."}
        appareil = (appareil or "").strip()
        if not appareil or len(appareil) > 64:
            return 400, {"erreur": "Identifiant d'appareil manquant ou invalide."}
        appareil_nom = (appareil_nom or "").strip()[:80]
        conn = self._db()
        if client["appareil_id"] and client["appareil_id"] != appareil:
            return 409, {
                "erreur": "Cette clé d'activation est déjà utilisée sur un autre appareil. Contactez votre "
                          "fournisseur pour transférer votre licence."
            }
        if not client["appareil_id"]:
            conn.execute(
                "UPDATE clients SET appareil_id = ?, appareil_nom = ?, date_activation = ? WHERE id = ?",
                (appareil, appareil_nom, self._maintenant(), client["id"]),
            )
            conn.commit()
            self._journaliser("Activation", f"{appareil_nom or 'Ordinateur'} ({appareil})", client["id"],
                              client["nom"])
        elif appareil_nom and appareil_nom != client["appareil_nom"]:
            conn.execute("UPDATE clients SET appareil_nom = ? WHERE id = ?", (appareil_nom, client["id"]))
            conn.commit()
        self._enregistrer_activite(client["id"], appareil, appareil_nom, version, ip)
        return 200, self._reponse_signee(self.obtenir_client(client["id"]))

    def repondre_verification(self, cle_saisie: str, appareil: str, appareil_nom: str = "", version: str = "",
                              ip: str = "") -> tuple[int, dict]:
        """POST /api/verifier : contrôle la clé et l'appareil, renvoie l'état signé (actif, expiré, suspendu)."""
        cle = normaliser_cle(cle_saisie)
        if not cle:
            return 400, {"erreur": "Clé d'activation invalide."}
        client = self.obtenir_par_cle(cle)
        if client is None:
            return 404, {"erreur": "Clé d'activation inconnue ou supprimée. Contactez votre fournisseur."}
        appareil = (appareil or "").strip()
        if not appareil or len(appareil) > 64:
            return 400, {"erreur": "Identifiant d'appareil manquant ou invalide."}
        appareil_nom = (appareil_nom or "").strip()[:80]
        conn = self._db()
        if client["appareil_id"] and client["appareil_id"] != appareil:
            self._journaliser("Appareil refusé",
                              f"Vérification depuis un autre appareil ({appareil_nom or appareil})",
                              client["id"], client["nom"])
            return 409, {
                "erreur": "Cette licence est déjà utilisée sur un autre appareil. Contactez votre fournisseur "
                          "pour transférer votre licence."
            }
        if not client["appareil_id"]:
            # L'appareil avait été libéré par l'éditeur : on le lie à nouveau automatiquement.
            conn.execute(
                "UPDATE clients SET appareil_id = ?, appareil_nom = ?, date_activation = ? WHERE id = ?",
                (appareil, appareil_nom, self._maintenant(), client["id"]),
            )
            conn.commit()
            self._journaliser("Activation", f"{appareil_nom or 'Ordinateur'} ({appareil})", client["id"],
                              client["nom"])
        self._enregistrer_activite(client["id"], appareil, appareil_nom, version, ip)
        return 200, self._reponse_signee(self.obtenir_client(client["id"]))

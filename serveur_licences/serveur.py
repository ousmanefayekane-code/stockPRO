"""Serveur de licences StockPro (console d'administration web + API pour les clients).

Lancement local :
    python serveur_licences/serveur.py                 (http://127.0.0.1:8765)
    python serveur_licences/serveur.py --host 0.0.0.0  (accessible sur le réseau)

Déploiement sur Internet : voir GUIDE_LICENCES.md.
Bibliothèque standard uniquement (http.server + sqlite3).
"""
from __future__ import annotations

import argparse
import hmac
import html
import json
import re
import secrets
import sys
import threading
import time
import traceback
import webbrowser
from datetime import date, datetime
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlencode, urlparse

try:  # exécution directe : python serveur_licences/serveur.py
    from .coeur import (
        BaseLicences, ajouter_mois, date_fr, horodatage_fr, normaliser_cle,
    )
except ImportError:  # pragma: no cover
    from coeur import (  # type: ignore
        BaseLicences, ajouter_mois, date_fr, horodatage_fr, normaliser_cle,
    )

NOM_COOKIE = "sp_licence_session"
DUREE_SESSION = 12 * 3600
DOSSIER_STATIQUE = Path(__file__).resolve().parent
VERSION_SERVEUR = "1.0.0"

# ===== Styles et script (jamais interpolés : constantes) =====================

CSS = """
* { box-sizing: border-box; }
body { margin: 0; background: #f1f5f9; color: #0f172a;
       font-family: "Segoe UI", system-ui, -apple-system, Roboto, Arial, sans-serif; font-size: 15px; line-height: 1.45; }
a { color: #2563eb; text-decoration: none; }
a:hover { text-decoration: underline; }
code, .mono { font-family: Consolas, "Cascadia Mono", "Courier New", monospace; }
.topbar { background: #0f172a; color: #fff; }
.topbar-inner { max-width: 1200px; margin: 0 auto; padding: 12px 24px; display: flex; align-items: center; gap: 22px; flex-wrap: wrap; }
.brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 18px; color: #fff; }
.brand img { width: 34px; height: 34px; border-radius: 8px; }
.brand small { display: block; font-size: 11px; font-weight: 600; color: #93c5fd; letter-spacing: .6px; text-transform: uppercase; }
.topbar nav { display: flex; gap: 4px; margin-left: auto; align-items: center; flex-wrap: wrap; }
.topbar nav a { color: #cbd5e1; padding: 8px 12px; border-radius: 8px; font-weight: 500; }
.topbar nav a:hover { background: #1e293b; color: #fff; text-decoration: none; }
.topbar nav a.deco { color: #fca5a5; }
.topbar nav .admin { color: #94a3b8; font-size: 13px; margin-right: 8px; }
.conteneur { max-width: 1200px; margin: 0 auto; padding: 26px 24px 60px; }
h1 { font-size: 24px; margin: 0 0 4px; }
h2 { font-size: 17px; margin: 0 0 4px; }
.muted { color: #64748b; }
.small { font-size: 13px; }
.entete { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; flex-wrap: wrap; margin-bottom: 18px; }
.grille-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 18px; }
.stat { background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 14px 16px; }
.stat .valeur { font-size: 26px; font-weight: 700; line-height: 1.1; }
.stat .libelle { color: #64748b; font-size: 12px; text-transform: uppercase; letter-spacing: .4px; font-weight: 600; margin-top: 4px; }
.stat.vert .valeur { color: #059669; } .stat.rouge .valeur { color: #dc2626; }
.stat.orange .valeur { color: #d97706; } .stat.bleu .valeur { color: #2563eb; }
.card { background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 18px 20px; margin-bottom: 16px; }
.card > .card-entete { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 10px; }
.flash { padding: 11px 14px; border-radius: 10px; margin-bottom: 16px; font-weight: 500; }
.flash.ok { background: #d1fae5; color: #065f46; border: 1px solid #a7f3d0; }
.flash.err { background: #fee2e2; color: #991b1b; border: 1px solid #fecaca; }
.flash.warn { background: #fef3c7; color: #92400e; border: 1px solid #fde68a; }
.badge { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 700; white-space: nowrap; }
.badge.actif { background: #d1fae5; color: #065f46; }
.badge.expire { background: #fee2e2; color: #991b1b; }
.badge.suspendu { background: #fee2e2; color: #991b1b; }
.badge.neutre { background: #e2e8f0; color: #334155; }
.badge.bleu { background: #dbeafe; color: #1e40af; }
.btn { display: inline-block; border: 1px solid #2563eb; background: #2563eb; color: #fff; padding: 8px 14px; border-radius: 8px;
       font-size: 14px; font-weight: 600; cursor: pointer; font-family: inherit; line-height: 1.3; }
.btn:hover { background: #1d4ed8; border-color: #1d4ed8; text-decoration: none; }
.btn-outline { background: #fff; color: #0f172a; border-color: #cbd5e1; }
.btn-outline:hover { background: #f1f5f9; border-color: #94a3b8; }
.btn-danger { background: #dc2626; border-color: #dc2626; }
.btn-danger:hover { background: #b91c1c; border-color: #b91c1c; }
.btn-outline-danger { background: #fff; color: #dc2626; border-color: #fca5a5; }
.btn-outline-danger:hover { background: #fee2e2; border-color: #f87171; }
.btn-vert { background: #059669; border-color: #059669; }
.btn-vert:hover { background: #047857; border-color: #047857; }
.btn-sm { padding: 5px 10px; font-size: 13px; }
.btn-large { width: 100%; padding: 11px 14px; font-size: 15px; margin-top: 16px; }
.tableau-enveloppe { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th { text-align: left; font-size: 12px; text-transform: uppercase; letter-spacing: .4px; color: #64748b; padding: 8px 10px;
     border-bottom: 2px solid #e2e8f0; white-space: nowrap; }
td { padding: 11px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
tr:last-child td { border-bottom: none; }
tbody tr:hover td { background: #f8fafc; }
.cle { display: inline-block; background: #f1f5f9; border: 1px solid #e2e8f0; padding: 3px 8px; border-radius: 6px;
       font-weight: 700; font-size: 13px; letter-spacing: .4px; white-space: nowrap; }
.cle-grande { font-size: 22px; padding: 12px 16px; letter-spacing: 1px; background: #eff6ff; border-color: #bfdbfe; color: #1e3a8a; }
label { display: block; font-weight: 600; font-size: 13px; color: #334155; margin: 12px 0 4px; }
input[type=text], input[type=password], input[type=email], input[type=tel], input[type=number], input[type=date], select, textarea {
  width: 100%; padding: 9px 11px; border: 1px solid #cbd5e1; border-radius: 8px; font-family: inherit; font-size: 14px;
  color: #0f172a; background: #fff; }
input:focus, select:focus, textarea:focus { outline: 2px solid #93c5fd; border-color: #2563eb; }
textarea { min-height: 72px; resize: vertical; }
.form-grille { display: grid; grid-template-columns: 1fr 1fr; gap: 0 18px; }
.form-grille .pleine { grid-column: 1 / -1; }
.aide { font-size: 12.5px; color: #64748b; margin-top: 3px; }
.filtres { display: flex; gap: 10px; flex-wrap: wrap; align-items: flex-end; margin-bottom: 14px; }
.filtres .champ { flex: 1 1 220px; }
.filtres .champ select, .filtres .champ input { margin-top: 4px; }
.actions-ligne { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
.deux-colonnes { display: grid; grid-template-columns: 1.15fr .85fr; gap: 16px; align-items: start; }
@media (max-width: 850px) { .deux-colonnes { grid-template-columns: 1fr; } .form-grille { grid-template-columns: 1fr; } }
.info-liste { display: grid; grid-template-columns: 150px 1fr; gap: 6px 12px; font-size: 14px; margin: 8px 0 0; }
.info-liste dt { color: #64748b; margin: 0; }
.info-liste dd { margin: 0; word-break: break-word; }
.message-client { background: #fef3c7; border: 1px solid #fde68a; color: #78350f; border-radius: 8px; padding: 9px 12px; margin-top: 10px; font-size: 14px; }
.formulaire-inline { display: inline; }
hr { border: none; border-top: 1px solid #e2e8f0; margin: 16px 0; }
.login-wrap { min-height: 80vh; display: flex; align-items: center; justify-content: center; }
.login-card { width: 100%; max-width: 410px; padding: 26px 28px; box-shadow: 0 10px 30px rgba(15, 23, 42, .08); }
.login-brand { display: flex; align-items: center; gap: 12px; margin-bottom: 18px; }
.login-brand img { width: 52px; height: 52px; }
.login-brand h1 { font-size: 21px; margin: 0; }
.login-card .btn-large { margin-top: 18px; }
.footer { text-align: center; color: #94a3b8; font-size: 12px; margin-top: 26px; }
.alerte-bloc { background: #fff7ed; border: 1px solid #fed7aa; color: #9a3412; border-radius: 10px; padding: 12px 14px; margin-bottom: 16px; font-size: 14px; }
"""

JS = """
function copierCle(bouton) {
  var source = document.getElementById('cle-valeur');
  if (!source) return;
  var texte = source.innerText.trim();
  function ok() { var t = bouton.innerText; bouton.innerText = 'Copiée !'; setTimeout(function () { bouton.innerText = t; }, 1600); }
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(texte).then(ok, function () { secours(); });
  } else { secours(); }
  function secours() {
    var zone = document.createElement('textarea');
    zone.value = texte; document.body.appendChild(zone); zone.select();
    try { document.execCommand('copy'); ok(); } catch (e) {}
    document.body.removeChild(zone);
  }
}
"""


def e(valeur) -> str:
    return html.escape("" if valeur is None else str(valeur), quote=True)


def euro_nombre(valeur) -> str:
    """Formatage simple d'un montant : 1500 → « 1 500 », 12,5 → « 12,5 »."""
    try:
        nombre = float(valeur or 0)
    except (TypeError, ValueError):
        return "0"
    if abs(nombre - round(nombre)) < 0.005:
        return f"{int(round(nombre)):,}".replace(",", " ")
    return f"{nombre:,.2f}".replace(",", " ").replace(".", ",")


def il_y_a(valeur: str | None) -> str:
    if not valeur:
        return "Jamais"
    try:
        dt = datetime.strptime(str(valeur)[:19], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return str(valeur)
    secondes = int((datetime.now() - dt).total_seconds())
    if secondes < 0:
        return horodatage_fr(valeur)
    if secondes < 60:
        return "à l'instant"
    if secondes < 3600:
        return f"il y a {secondes // 60} min"
    if secondes < 86400:
        return f"il y a {secondes // 3600} h"
    return f"il y a {secondes // 86400} j"


def _layout(titre: str, contenu: str, connecte: bool = False, admin_nom: str = "", message=None) -> str:
    flash = ""
    if message and message[0]:
        type_flash = "ok" if message[1] == "ok" else "err"
        flash = f'<div class="flash {type_flash}">{e(message[0])}</div>'
    nav = ""
    if connecte:
        nav = f"""
        <nav>
          <span class="admin">Administrateur : {e(admin_nom)}</span>
          <a href="/">Clients</a>
          <a href="/clients/nouveau">Nouveau client</a>
          <a href="/journal">Journal</a>
          <a href="/parametres">Paramètres</a>
          <a class="deco" href="/deconnexion">Déconnexion</a>
        </nav>"""
    retour = "" if connecte else ' target="_self"'
    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(titre)} — StockPro Licences</title>
<style>{CSS}</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <a class="brand" href="/" style="text-decoration:none">
      <img src="/logo.png" alt="" onerror="this.style.visibility='hidden'">
      <span>StockPro<small>Console des licences</small></span>
    </a>
    {nav}
  </div>
</header>
<main class="conteneur">
{flash}
{contenu}
<p class="footer">StockPro — Console des licences {VERSION_SERVEUR} · réservée à l'éditeur du logiciel</p>
</main>
<script>{JS}</script>
</body>
</html>"""


# ===== Vues ==================================================================


def vue_connexion(erreur: str = "", defaut: bool = False) -> str:
    alerte = ""
    if defaut:
        alerte = (
            '<div class="flash warn">Première utilisation : connectez-vous avec <b>admin</b> / <b>admin</b>, '
            "puis changez le mot de passe dans l'onglet <b>Paramètres</b>.</div>"
        )
    erreur_html = f'<div class="flash err">{e(erreur)}</div>' if erreur else ""
    contenu = f"""
    <div class="login-wrap">
      <div class="card login-card">
        <div class="login-brand">
          <img src="/logo.png" alt="">
          <div><h1>Console des licences</h1><div class="muted">Espace réservé à l'éditeur de StockPro</div></div>
        </div>
        {alerte}{erreur_html}
        <form method="post" action="/connexion" autocomplete="off">
          <label for="utilisateur">Identifiant</label>
          <input id="utilisateur" name="utilisateur" type="text" value="admin" required autofocus>
          <label for="mot_de_passe">Mot de passe</label>
          <input id="mot_de_passe" name="mot_de_passe" type="password" required>
          <button class="btn btn-primary btn-large" type="submit">Se connecter</button>
        </form>
        <p class="muted small" style="margin-top:16px">Cette console permet de créer les clés d'activation, de suivre les
        abonnements et les paiements, et de bloquer à distance le logiciel des clients qui n'ont pas payé.</p>
      </div>
    </div>"""
    return _layout("Connexion", contenu, connecte=False)


def _badge_client(client: dict) -> str:
    statut = client["statut_effectif"]
    if statut == "suspendu":
        return '<span class="badge suspendu">Suspendu</span>'
    if statut == "expire":
        return '<span class="badge expire">Expiré</span>'
    if not client.get("appareil_id"):
        return '<span class="badge actif">Actif</span> <span class="badge neutre">Non activé</span>'
    return '<span class="badge actif">Actif</span>'


def _texte_expiration(client: dict) -> str:
    base = date_fr(client["date_expiration"])
    jours = client["jours_restants"]
    if client["statut_effectif"] == "expire":
        if jours < -1:
            return f'<div>{base}</div><div class="muted small">expiré depuis {-jours} jours</div>'
        if jours == -1:
            return f'<div>{base}</div><div class="muted small">expiré hier</div>'
        return f'<div>{base}</div><div class="muted small">expire aujourd\'hui</div>'
    if jours == 0:
        return f'<div>{base}</div><div class="muted small" style="color:#d97706;font-weight:600">expire aujourd\'hui</div>'
    if jours == 1:
        return f'<div>{base}</div><div class="muted small" style="color:#d97706;font-weight:600">dans 1 jour</div>'
    if jours <= 7:
        return f'<div>{base}</div><div class="muted small" style="color:#d97706;font-weight:600">dans {jours} jours</div>'
    return f'<div>{base}</div><div class="muted small">dans {jours} jours</div>'


def vue_tableau(base: BaseLicences, session: dict, params: dict, message=None) -> str:
    recherche = (params.get("q", [""])[0] or "").strip()
    filtre = (params.get("filtre", ["tous"])[0] or "tous").strip()
    clients = base.lister_clients(recherche, filtre)
    stats = base.statistiques()
    cartes = [
        ("Clients", stats["total"], ""),
        ("Actifs", stats["actifs"], "vert"),
        ("Expirent bientôt (7 j)", stats["expire_bientot"], "orange"),
        ("Expirés", stats["expires"], "rouge"),
        ("Suspendus", stats["suspendus"], "rouge"),
        ("En ligne (24 h)", stats["en_ligne"], "bleu"),
    ]
    stats_html = "".join(
        f'<div class="stat {classe}"><div class="valeur">{valeur}</div><div class="libelle">{e(libelle)}</div></div>'
        for libelle, valeur, classe in cartes
    )
    options = [("tous", "Tous les clients"), ("actifs", "Actifs"), ("expires", "Expirés"),
               ("suspendus", "Suspendus"), ("non_actives", "Jamais activés"), ("en_ligne", "En ligne (24 h)")]
    options_html = "".join(
        f'<option value="{val}"{" selected" if val == filtre else ""}>{e(lib)}</option>' for val, lib in options
    )
    lignes = []
    for c in clients:
        appareil = "—"
        if c["appareil_id"]:
            en_ligne = ' <span class="badge bleu">En ligne</span>' if c["en_ligne"] else ""
            appareil = f'{e(c["appareil_nom"] or "Ordinateur")}{en_ligne}<div class="muted small mono">{e(c["appareil_id"])}</div>'
        else:
            appareil = '<span class="muted small">Pas encore activé</span>'
        dernier = c["dernier_paiement"]
        if dernier:
            paiement = (f'<div>{e(euro_nombre(dernier["montant"]))}</div>'
                        f'<div class="muted small">{e(horodatage_fr(dernier["date"] + " 00:00:00"))}</div>')
        else:
            paiement = '<span class="muted small">Aucun paiement</span>'
        nom_html = f'<b>{e(c["nom"])}</b>'
        if c["entreprise"] and c["entreprise"].strip().lower() != c["nom"].strip().lower():
            nom_html += f'<div class="muted small">{e(c["entreprise"])}</div>'
        lignes.append(
            f"<tr><td>{nom_html}</td>"
            f'<td><span class="cle">{e(c["cle"])}</span></td>'
            f"<td>{appareil}</td>"
            f"<td>{_texte_expiration(c)}</td>"
            f"<td>{_badge_client(c)}</td>"
            f"<td>{paiement}</td>"
            f'<td><div class="muted small" title="{e(c["derniere_verification"])}">{e(il_y_a(c["derniere_verification"]))}</div></td>'
            f'<td><a class="btn btn-outline btn-sm" href="/clients/{c["id"]}">Gérer</a></td></tr>'
        )
    if lignes:
        tableau = f"""
        <div class="tableau-enveloppe">
        <table>
          <thead><tr><th>Client</th><th>Clé d'activation</th><th>Appareil</th><th>Expiration</th><th>Statut</th>
          <th>Dernier paiement</th><th>Dernière vérif.</th><th></th></tr></thead>
          <tbody>{''.join(lignes)}</tbody>
        </table></div>"""
    else:
        if recherche or filtre != "tous":
            tableau = '<p class="muted" style="padding:18px 4px">Aucun client ne correspond à votre recherche.</p>'
        else:
            tableau = (
                '<div style="text-align:center;padding:36px 16px">'
                '<p style="font-size:17px;font-weight:600;margin:0 0 6px">Aucun client pour le moment</p>'
                '<p class="muted" style="margin:0 0 18px">Créez votre premier client pour générer une clé d\'activation '
                'et définir la durée de son abonnement.</p>'
                '<a class="btn" href="/clients/nouveau">+ Nouveau client</a></div>'
            )
    contenu = f"""
    <div class="entete">
      <div><h1>Clients et abonnements</h1>
      <div class="muted">Créez les clés d'activation, suivez les paiements et bloquez un logiciel à distance.</div></div>
      <a class="btn" href="/clients/nouveau">+ Nouveau client</a>
    </div>
    <div class="grille-stats">{stats_html}</div>
    <div class="card">
      <form method="get" action="/" class="filtres">
        <div class="champ"><label for="q" style="margin-top:0">Rechercher</label>
          <input id="q" type="text" name="q" value="{e(recherche)}" placeholder="Nom, entreprise, clé, téléphone, appareil…"></div>
        <div class="champ" style="flex:0 1 220px"><label for="filtre" style="margin-top:0">Afficher</label>
          <select id="filtre" name="filtre">{options_html}</select></div>
        <button class="btn btn-outline" type="submit">Filtrer</button>
        {f'<a class="btn btn-outline" href="/">Réinitialiser</a>' if (recherche or filtre != "tous") else ''}
      </form>
      {tableau}
    </div>"""
    return _layout("Clients", contenu, connecte=True, admin_nom=session.get("utilisateur", ""), message=message)


def vue_nouveau(base: BaseLicences, session: dict, valeurs: dict | None = None, erreur: str = "",
                message=None) -> str:
    v = valeurs or {}
    durees = [(1, "1 mois"), (2, "2 mois"), (3, "3 mois"), (6, "6 mois"), (12, "12 mois"),
              (24, "24 mois (2 ans)"), (36, "36 mois (3 ans)")]
    duree_choisie = str(v.get("mois", "1"))
    options = "".join(
        f'<option value="{m}"{" selected" if str(m) == duree_choisie else ""}>{e(lib)}</option>' for m, lib in durees
    )
    erreur_html = f'<div class="flash err">{e(erreur)}</div>' if erreur else ""
    contenu = f"""
    <div class="entete">
      <div><h1>Nouveau client</h1>
      <div class="muted">Une clé d'activation unique sera générée et associée à l'abonnement.</div></div>
      <a class="btn btn-outline" href="/">← Retour aux clients</a>
    </div>
    {erreur_html}
    <form method="post" action="/clients/nouveau" class="card" autocomplete="off">
      <input type="hidden" name="csrf" value="{e(session['csrf'])}">
      <input type="hidden" name="action" value="creer">
      <h2>Identité du client</h2>
      <div class="form-grille">
        <div><label for="nom">Nom du client ou de la boutique *</label>
          <input id="nom" name="nom" type="text" value="{e(v.get('nom', ''))}" required maxlength="120" autofocus></div>
        <div><label for="entreprise">Entreprise (facultatif)</label>
          <input id="entreprise" name="entreprise" type="text" value="{e(v.get('entreprise', ''))}" maxlength="120"></div>
        <div><label for="telephone">Téléphone</label>
          <input id="telephone" name="telephone" type="tel" value="{e(v.get('telephone', ''))}" maxlength="40"></div>
        <div><label for="email">E-mail</label>
          <input id="email" name="email" type="email" value="{e(v.get('email', ''))}" maxlength="120"></div>
      </div>
      <hr>
      <h2>Abonnement</h2>
      <div class="form-grille">
        <div><label for="mois">Durée de l'abonnement</label>
          <select id="mois" name="mois">{options}</select>
          <div class="aide">L'échéance sera calculée à partir d'aujourd'hui.</div></div>
        <div><label for="montant">Montant encaissé (facultatif)</label>
          <input id="montant" name="montant" type="number" min="0" step="0.01" value="{e(v.get('montant', ''))}"
                 placeholder="ex. 15000">
          <div class="aide">Ce montant sera enregistré comme premier paiement.</div></div>
        <div class="pleine"><label for="message">Message affiché au client en cas de blocage (facultatif)</label>
          <input id="message" name="message" type="text" value="{e(v.get('message', ''))}" maxlength="300"
                 placeholder="ex. Merci de régler votre abonnement auprès du service commercial."></div>
        <div class="pleine"><label for="notes">Notes internes (jamais visibles par le client)</label>
          <textarea id="notes" name="notes" maxlength="2000">{e(v.get('notes', ''))}</textarea></div>
      </div>
      <div class="actions-ligne" style="margin-top:18px">
        <button class="btn" type="submit">Créer le client et générer la clé</button>
        <a class="btn btn-outline" href="/">Annuler</a>
      </div>
    </form>"""
    return _layout("Nouveau client", contenu, connecte=True, admin_nom=session.get("utilisateur", ""), message=message)


def vue_client(base: BaseLicences, client: dict, session: dict, message=None) -> str:
    c = client
    statut = c["statut_effectif"]
    csrf = e(session["csrf"])
    badges = _badge_client(c)
    if c["appareil_id"]:
        badges += ' <span class="badge bleu">En ligne</span>' if c["en_ligne"] else ' <span class="badge neutre">Hors ligne</span>'
    message_client = ""
    if c["message"]:
        message_client = f'<div class="message-client"><b>Message affiché au client :</b> {e(c["message"])}</div>'
    appareil = "<span class='muted'>Aucun appareil lié (clé jamais activée)</span>"
    if c["appareil_id"]:
        appareil = (
            f'<b>{e(c["appareil_nom"] or "Ordinateur")}</b><br>'
            f'<span class="mono small">{e(c["appareil_id"])}</span>'
            f'<div class="muted small">Activé le {e(horodatage_fr(c["date_activation"]))} · '
            f'dernière vérification {e(il_y_a(c["derniere_verification"]))}'
            + (f' · version {e(c["derniere_version"])}' if c["derniere_version"] else "")
            + (f' · IP {e(c["derniere_ip"])}' if c["derniere_ip"] else "")
            + "</div>"
        )
    # Paiements
    paiements = base.paiements(c["id"])
    if paiements:
        lignes_p = "".join(
            f'<tr><td>{e(date_fr(p["date"]))}</td><td><b>{e(euro_nombre(p["montant"]))}</b></td>'
            f'<td>{e(p["mois"]) if p["mois"] else "—"}</td><td>{e(p["note"]) or "—"}</td></tr>'
            for p in paiements
        )
        tableau_p = (
            '<div class="tableau-enveloppe"><table><thead><tr><th>Date</th><th>Montant</th><th>Mois</th><th>Note</th>'
            f"</tr></thead><tbody>{lignes_p}</tbody></table></div>"
            f'<p class="muted small" style="margin:10px 0 0">Total encaissé : <b>{e(euro_nombre(c["total_paye"]))}</b></p>'
        )
    else:
        tableau_p = '<p class="muted" style="margin:6px 0">Aucun paiement enregistré pour ce client.</p>'
    # Historique
    journal = base.journal_client(c["id"])
    if journal:
        lignes_j = "".join(
            f'<tr><td class="small" style="white-space:nowrap">{e(horodatage_fr(j["date"]))}</td>'
            f'<td><b>{e(j["action"])}</b></td><td class="small">{e(j["detail"])}</td></tr>' for j in journal
        )
        tableau_j = (
            '<div class="tableau-enveloppe"><table><thead><tr><th>Date</th><th>Action</th><th>Détail</th></tr></thead>'
            f"<tbody>{lignes_j}</tbody></table></div>"
        )
    else:
        tableau_j = '<p class="muted" style="margin:6px 0">Aucun événement enregistré.</p>'

    # Formulaire d'action selon le statut commercial
    if c["statut"] == "suspendu":
        action_statut = f"""
        <form method="post" action="/clients/{c['id']}/action">
          <input type="hidden" name="csrf" value="{csrf}">
          <input type="hidden" name="action" value="reactiver">
          <label for="message-reactivation">Message affiché au client (facultatif)</label>
          <input id="message-reactivation" name="message" type="text" value="{e(c['message'])}" maxlength="300"
                 placeholder="ex. Merci, votre abonnement a été régularisé.">
          <p class="aide">Le client reprendra immédiatement l'usage du logiciel à sa prochaine vérification.</p>
          <button class="btn btn-vert" type="submit" style="margin-top:8px">Réactiver l'accès</button>
        </form>"""
    else:
        action_statut = f"""
        <form method="post" action="/clients/{c['id']}/action"
              onsubmit="return confirm('Suspendre cet abonnement ? Le logiciel du client sera bloqué à sa prochaine vérification (immédiatement s\\'il est en ligne).');">
          <input type="hidden" name="csrf" value="{csrf}">
          <input type="hidden" name="action" value="suspendre">
          <label for="message-suspension">Message affiché au client (facultatif)</label>
          <input id="message-suspension" name="message" type="text" value="{e(c['message'])}" maxlength="300"
                 placeholder="ex. Merci de régler votre abonnement auprès de votre fournisseur.">
          <p class="aide">Tant que l'abonnement est suspendu, le logiciel se bloque dès qu'il joint le serveur
          (au démarrage ou lors de la vérification horaire).</p>
          <button class="btn btn-danger" type="submit" style="margin-top:8px">Suspendre (bloquer le logiciel)</button>
        </form>"""

    liberer = ""
    if c["appareil_id"]:
        liberer = f"""
        <hr>
        <form method="post" action="/clients/{c['id']}/action"
              onsubmit="return confirm('Libérer l\\'appareil ? Le client pourra alors activer sa clé sur un autre ordinateur.');">
          <input type="hidden" name="csrf" value="{csrf}">
          <input type="hidden" name="action" value="liberer">
          <button class="btn btn-outline" type="submit">Libérer l'appareil (autoriser un autre ordinateur)</button>
          <p class="aide">L'appareil actuel devra réactiver la clé pour continuer à utiliser le logiciel.</p>
        </form>"""

    supprimer = f"""
        <hr>
        <form method="post" action="/clients/{c['id']}/action"
              onsubmit="return confirm('Supprimer définitivement ce client et sa clé ? Le logiciel du client sera bloqué dès sa prochaine vérification. Cette action est irréversible.');">
          <input type="hidden" name="csrf" value="{csrf}">
          <input type="hidden" name="action" value="supprimer">
          <button class="btn btn-outline-danger" type="submit">Supprimer le client et bloquer sa clé</button>
        </form>"""

    options_mois = "".join(f'<option value="{m}"{" selected" if m == 1 else ""}>{m} mois</option>' for m in (1, 2, 3, 6, 12))
    reactiver_case = ""
    if c["statut"] == "suspendu":
        reactiver_case = (
            '<label style="display:flex;gap:8px;align-items:center;font-weight:500;margin-top:10px">'
            '<input type="checkbox" name="reactiver" value="1" checked style="width:auto"> Réactiver le client '
            "(lever la suspension)</label>"
        )

    contenu = f"""
    <div class="entete">
      <div>
        <a href="/" class="small">← Tous les clients</a>
        <h1 style="margin-top:6px">{e(c["nom_complet"])} {badges}</h1>
        <div class="muted">Client depuis le {e(date_fr(c["date_creation"][:10]))}
        {(' · ' + e(c["telephone"])) if c["telephone"] else ''}{(' · ' + e(c["email"])) if c["email"] else ''}</div>
      </div>
      <div class="actions-ligne">
        <a class="btn btn-outline" href="/clients/{c['id']}/modifier">Modifier la fiche</a>
      </div>
    </div>

    <div class="card">
      <div class="card-entete"><div><h2>Clé d'activation du client</h2>
      <div class="muted small">À communiquer au client : il la saisit au premier lancement de StockPro.</div></div>
      <button class="btn btn-outline btn-sm" type="button" onclick="copierCle(this)">Copier la clé</button></div>
      <span class="cle cle-grande" id="cle-valeur">{e(c["cle"])}</span>
    </div>

    <div class="deux-colonnes">
      <div>
        <div class="card">
          <h2>Abonnement</h2>
          <dl class="info-liste" style="margin-top:12px">
            <dt>Statut</dt><dd>{_badge_client(c)}</dd>
            <dt>Date d'expiration</dt><dd><b>{e(date_fr(c["date_expiration"]))}</b>
              {f'<span class="muted small">({c["jours_restants"]} jour(s) restant(s))</span>' if c["statut_effectif"] == "actif" else ''}</dd>
            <dt>Appareil lié</dt><dd>{appareil}</dd>
            <dt>Dernière vérification</dt><dd>{e(horodatage_fr(c["derniere_verification"]))} <span class="muted small">({e(il_y_a(c["derniere_verification"]))})</span></dd>
            <dt>Total encaissé</dt><dd>{e(euro_nombre(c["total_paye"]))}</dd>
          </dl>
          {message_client}
        </div>

        <div class="card">
          <h2>Enregistrer un paiement</h2>
          <p class="muted small" style="margin-bottom:4px">Prolonge l'abonnement à partir d'aujourd'hui, ou de la date
          d'expiration si elle est encore future. Le client bloqué pour impayé est réactivé automatiquement.</p>
          <form method="post" action="/clients/{c['id']}/action" autocomplete="off">
            <input type="hidden" name="csrf" value="{csrf}">
            <input type="hidden" name="action" value="paiement">
            <div class="form-grille">
              <div><label for="montant">Montant reçu</label>
                <input id="montant" name="montant" type="number" min="0" step="0.01" value="" placeholder="ex. 15000" required></div>
              <div><label for="mois-paiement">Période achetée</label>
                <select id="mois-paiement" name="mois">{options_mois}</select></div>
              <div class="pleine"><label for="note">Note (facultatif)</label>
                <input id="note" name="note" type="text" maxlength="200" placeholder="ex. Abonnement janvier, espèces, mobile money…"></div>
            </div>
            {reactiver_case}
            <button class="btn" type="submit" style="margin-top:12px">Enregistrer le paiement</button>
          </form>
        </div>

        <div class="card">
          <div class="card-entete"><h2>Paiements</h2></div>
          {tableau_p}
        </div>

        <div class="card">
          <h2>Historique du client</h2>
          <div style="margin-top:8px">{tableau_j}</div>
        </div>
      </div>

      <div>
        <div class="card">
          <h2>Actions</h2>
          <div style="margin-top:10px">{action_statut}</div>
          {liberer}
          {supprimer}
        </div>
        <div class="card">
          <h2>Coordonnées et notes</h2>
          <dl class="info-liste" style="margin-top:12px">
            <dt>Nom</dt><dd>{e(c["nom"])}</dd>
            <dt>Entreprise</dt><dd>{e(c["entreprise"]) or "—"}</dd>
            <dt>Téléphone</dt><dd>{e(c["telephone"]) or "—"}</dd>
            <dt>E-mail</dt><dd>{e(c["email"]) or "—"}</dd>
            <dt>Notes internes</dt><dd style="white-space:pre-wrap">{e(c["notes"]) or "—"}</dd>
          </dl>
        </div>
      </div>
    </div>"""
    return _layout(c["nom_complet"], contenu, connecte=True, admin_nom=session.get("utilisateur", ""),
                   message=message)


def vue_modifier(client: dict, session: dict, valeurs: dict | None = None, erreur: str = "") -> str:
    v = valeurs or {
        "nom": client["nom"], "entreprise": client["entreprise"], "telephone": client["telephone"],
        "email": client["email"], "date_expiration": client["date_expiration"], "message": client["message"],
        "notes": client["notes"],
    }
    erreur_html = f'<div class="flash err">{e(erreur)}</div>' if erreur else ""
    contenu = f"""
    <div class="entete">
      <div><a href="/clients/{client['id']}" class="small">← Retour à la fiche client</a>
      <h1 style="margin-top:6px">Modifier la fiche client</h1>
      <div class="muted">Clé d'activation : <span class="cle">{e(client['cle'])}</span> (non modifiable)</div></div>
    </div>
    {erreur_html}
    <form method="post" action="/clients/{client['id']}/modifier" class="card" autocomplete="off">
      <input type="hidden" name="csrf" value="{e(session['csrf'])}">
      <div class="form-grille">
        <div><label for="nom">Nom du client ou de la boutique *</label>
          <input id="nom" name="nom" type="text" value="{e(v.get('nom', ''))}" required maxlength="120"></div>
        <div><label for="entreprise">Entreprise (facultatif)</label>
          <input id="entreprise" name="entreprise" type="text" value="{e(v.get('entreprise', ''))}" maxlength="120"></div>
        <div><label for="telephone">Téléphone</label>
          <input id="telephone" name="telephone" type="text" value="{e(v.get('telephone', ''))}" maxlength="40"></div>
        <div><label for="email">E-mail</label>
          <input id="email" name="email" type="email" value="{e(v.get('email', ''))}" maxlength="120"></div>
        <div><label for="date_expiration">Date d'expiration de l'abonnement *</label>
          <input id="date_expiration" name="date_expiration" type="date" value="{e(v.get('date_expiration', ''))}" required>
          <div class="aide">L'abonnement reste actif jusqu'à cette date incluse.</div></div>
        <div><label for="message">Message affiché au client en cas de blocage</label>
          <input id="message" name="message" type="text" value="{e(v.get('message', ''))}" maxlength="300"></div>
        <div class="pleine"><label for="notes">Notes internes</label>
          <textarea id="notes" name="notes" maxlength="2000">{e(v.get('notes', ''))}</textarea></div>
      </div>
      <div class="actions-ligne" style="margin-top:18px">
        <button class="btn" type="submit">Enregistrer les modifications</button>
        <a class="btn btn-outline" href="/clients/{client['id']}">Annuler</a>
      </div>
    </form>"""
    return _layout("Modifier " + client["nom"], contenu, connecte=True, admin_nom=session.get("utilisateur", ""))


def vue_journal(base: BaseLicences, session: dict, message=None) -> str:
    entrees = base.journal(300)
    if entrees:
        lignes_html = []
        for j in entrees:
            if j["client_id"] and j["client_nom"]:
                nom_html = f'<a href="/clients/{int(j["client_id"])}">{e(j["client_nom"])}</a>'
            else:
                nom_html = e(j["client_nom"]) or '<span class="muted">—</span>'
            lignes_html.append(
                f'<tr><td class="small" style="white-space:nowrap">{e(horodatage_fr(j["date"]))}</td>'
                f'<td>{nom_html}</td><td><b>{e(j["action"])}</b></td><td class="small">{e(j["detail"])}</td></tr>'
            )
        contenu_table = (
            '<div class="tableau-enveloppe"><table><thead><tr><th>Date</th><th>Client</th><th>Action</th><th>Détail</th>'
            f"</tr></thead><tbody>{''.join(lignes_html)}</tbody></table></div>"
        )
    else:
        contenu_table = '<p class="muted">Aucun événement pour le moment.</p>'
    contenu = f"""
    <div class="entete"><div><h1>Journal d'activité</h1>
    <div class="muted">Les 300 derniers événements : créations, activations, paiements, suspensions, réactivations…</div></div></div>
    <div class="card">{contenu_table}</div>"""
    return _layout("Journal", contenu, connecte=True, admin_nom=session.get("utilisateur", ""), message=message)


def vue_parametres(base: BaseLicences, session: dict, message=None, erreur: str = "") -> str:
    erreur_html = f'<div class="flash err">{e(erreur)}</div>' if erreur else ""
    alerte = ""
    if base.mot_de_passe_par_defaut():
        alerte = ('<div class="alerte-bloc"><b>Mot de passe par défaut :</b> changez-le dès maintenant, '
                  "la console est accessible à toute personne connaissant l'adresse du serveur.</div>")
    contenu = f"""
    <div class="entete"><div><h1>Paramètres</h1>
    <div class="muted">Compte administrateur et sauvegarde de la base des licences.</div></div></div>
    {alerte}{erreur_html}
    <div class="deux-colonnes">
      <div class="card">
        <h2>Mot de passe administrateur</h2>
        <p class="muted small">Identifiant : <b>{e(base.nom_admin())}</b>. Utilisez un mot de passe solide : il protège
        toutes les clés et la possibilité de bloquer les logiciels de vos clients.</p>
        <form method="post" action="/parametres" autocomplete="off">
          <input type="hidden" name="csrf" value="{e(session['csrf'])}">
          <label for="actuel">Mot de passe actuel</label>
          <input id="actuel" name="actuel" type="password" required>
          <label for="nouveau">Nouveau mot de passe (6 caractères minimum)</label>
          <input id="nouveau" name="nouveau" type="password" required minlength="6">
          <label for="confirmation">Confirmer le nouveau mot de passe</label>
          <input id="confirmation" name="confirmation" type="password" required minlength="6">
          <button class="btn" type="submit" style="margin-top:14px">Changer le mot de passe</button>
        </form>
      </div>
      <div>
        <div class="card">
          <h2>Base de données des licences</h2>
          <dl class="info-liste" style="margin-top:12px">
            <dt>Fichier</dt><dd class="mono small">{e(base.chemin)}</dd>
            <dt>Adresse de la console</dt><dd class="mono small">/ (cette page)</dd>
            <dt>API pour StockPro</dt><dd class="mono small">/api/activer · /api/verifier</dd>
          </dl>
          <p class="aide" style="margin-top:12px">Sauvegardez régulièrement le fichier <code>licences.db</code> (et, le cas
          échéant, <code>licences.db-wal</code> et <code>licences.db-shm</code>) : il contient tous vos clients, leurs clés
          et l'historique des paiements.</p>
        </div>
        <div class="card">
          <h2>Bon à savoir</h2>
          <p class="small muted" style="margin:6px 0">Un client dont l'abonnement est <b>suspendu</b> ou <b>expiré</b> voit
          son logiciel se bloquer dès la vérification suivante (au démarrage ou dans l'heure qui suit). S'il n'a plus
          Internet, le logiciel reste utilisable au maximum 7 jours après la dernière vérification réussie.</p>
        </div>
      </div>
    </div>"""
    return _layout("Paramètres", contenu, connecte=True, admin_nom=session.get("utilisateur", ""), message=message)


# ===== Serveur HTTP ==========================================================


class ServeurLicences(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, adresse, base: BaseLicences):
        self.base = base
        self.sessions: dict[str, dict] = {}
        self.sessions_verrou = threading.Lock()
        super().__init__(adresse, GestionnaireHTTP)


class GestionnaireHTTP(BaseHTTPRequestHandler):
    server_version = "StockProLicences/" + VERSION_SERVEUR
    protocol_version = "HTTP/1.1"

    # ----- utilitaires bas niveau ----------------------------------------

    def log_message(self, fmt, *args):  # console silencieuse (sauf erreurs)
        if getattr(self.server, "verbeux", False):
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    @property
    def base(self) -> BaseLicences:
        return self.server.base

    def _ip_client(self) -> str:
        xff = self.headers.get("X-Forwarded-For", "")
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0]

    def _est_https(self) -> bool:
        return self.headers.get("X-Forwarded-Proto", "").lower() == "https"

    def _lire_corps(self, limite: int = 65536) -> bytes:
        try:
            longueur = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            longueur = 0
        if longueur <= 0 or longueur > limite:
            return b""
        return self.rfile.read(longueur)

    def _lire_json(self) -> dict | None:
        try:
            donnees = json.loads(self._lire_corps().decode("utf-8"))
            return donnees if isinstance(donnees, dict) else None
        except (ValueError, UnicodeDecodeError):
            return None

    def _lire_formulaire(self) -> dict:
        brut = self._lire_corps().decode("utf-8", errors="replace")
        analyse = parse_qs(brut, keep_blank_values=True)
        return {cle: valeurs[0] for cle, valeurs in analyse.items()}

    def _json(self, code: int, obj: dict) -> None:
        corps = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(corps)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(corps)

    def _html(self, code: int, texte: str, entetes: list[tuple[str, str]] | None = None) -> None:
        corps = texte.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(corps)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        for nom, valeur in (entetes or []):
            self.send_header(nom, valeur)
        self.end_headers()
        self.wfile.write(corps)

    def _rediriger(self, url: str, entetes: list[tuple[str, str]] | None = None) -> None:
        self.send_response(303)
        self.send_header("Location", url)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        for nom, valeur in (entetes or []):
            self.send_header(nom, valeur)
        self.end_headers()

    def _octets(self, code: int, contenu: bytes, type_mime: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", type_mime)
        self.send_header("Content-Length", str(len(contenu)))
        self.send_header("Cache-Control", "public, max-age=3600")
        self.end_headers()
        self.wfile.write(contenu)

    def _url_message(self, chemin: str, message: str, type_: str = "ok") -> str:
        return f"{chemin}?{urlencode({'msg': message, 'type': type_})}"

    def _message(self, params: dict):
        msg = (params.get("msg", [""])[0] or "").strip()
        if not msg:
            return None
        return msg[:500], (params.get("type", ["ok"])[0] or "ok")

    # ----- sessions -------------------------------------------------------

    def _session_courante(self) -> dict | None:
        brut = self.headers.get("Cookie", "")
        if not brut:
            return None
        biscuits = SimpleCookie()
        try:
            biscuits.load(brut)
        except Exception:  # noqa: BLE001
            return None
        morsure = biscuits.get(NOM_COOKIE)
        if morsure is None:
            return None
        jeton = morsure.value
        with self.server.sessions_verrou:
            session = self.server.sessions.get(jeton)
            if session is None:
                return None
            if session["expire"] < time.time():
                self.server.sessions.pop(jeton, None)
                return None
            return session

    def _creer_session(self) -> tuple[str, dict]:
        jeton = secrets.token_urlsafe(32)
        session = {
            "jeton": jeton, "utilisateur": self.base.nom_admin(), "csrf": secrets.token_urlsafe(24),
            "expire": time.time() + DUREE_SESSION,
        }
        with self.server.sessions_verrou:
            self.server.sessions[jeton] = session
        return jeton, session

    def _cookie_session(self, jeton: str, max_age: int = DUREE_SESSION) -> tuple[str, str]:
        valeur = f"{NOM_COOKIE}={jeton}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}"
        if self._est_https():
            valeur += "; Secure"
        return ("Set-Cookie", valeur)

    def _exiger_admin(self) -> dict | None:
        session = self._session_courante()
        if session is None:
            self._rediriger("/connexion")
            return None
        return session

    def _csrf_ok(self, session: dict, formulaire: dict) -> bool:
        jeton = formulaire.get("csrf", "")
        return bool(jeton) and hmac.compare_digest(jeton, session.get("csrf", ""))

    def _page_erreur(self, code: int, titre: str, texte: str, session: dict | None = None) -> None:
        contenu = (
            f'<div class="card" style="max-width:560px;margin:40px auto;text-align:center">'
            f"<h1>{e(titre)}</h1><p class=\"muted\">{e(texte)}</p>"
            f'<p><a class="btn btn-outline" href="/">Retour à l\'accueil</a></p></div>'
        )
        self._html(code, _layout(titre, contenu, connecte=session is not None,
                                 admin_nom=(session or {}).get("utilisateur", "")))

    # ----- routage --------------------------------------------------------

    def do_GET(self):  # noqa: N802
        try:
            self._traiter_get()
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            try:
                self._page_erreur(500, "Erreur interne", "Une erreur inattendue s'est produite sur le serveur.")
            except Exception:  # noqa: BLE001
                pass

    def do_POST(self):  # noqa: N802
        try:
            self._traiter_post()
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            try:
                if self.path.startswith("/api/"):
                    self._json(500, {"erreur": "Erreur interne du serveur de licences."})
                else:
                    self._page_erreur(500, "Erreur interne", "Une erreur inattendue s'est produite sur le serveur.")
            except Exception:  # noqa: BLE001
                pass

    def _traiter_get(self):
        analyse = urlparse(self.path)
        chemin = analyse.path
        params = parse_qs(analyse.query, keep_blank_values=True)

        if chemin == "/logo.png":
            fichier = DOSSIER_STATIQUE / "logo.png"
            if fichier.exists():
                self._octets(200, fichier.read_bytes(), "image/png")
            else:
                self._octets(404, b"", "image/png")
            return
        if chemin == "/favicon.ico":
            self._octets(204, b"", "image/x-icon")
            return
        if chemin == "/api/sante":
            self._json(200, {"ok": True, "service": "StockPro Licences", "version": VERSION_SERVEUR})
            return
        if chemin == "/connexion":
            session = self._session_courante()
            if session is not None:
                self._rediriger("/")
                return
            self._html(200, vue_connexion(defaut=self.base.mot_de_passe_par_defaut()))
            return
        if chemin == "/deconnexion":
            session = self._session_courante()
            if session is not None:
                with self.server.sessions_verrou:
                    self.server.sessions.pop(session["jeton"], None)
            self._rediriger("/connexion", [self._cookie_session("", 0)])
            return

        session = self._exiger_admin()
        if session is None:
            return

        if chemin == "/":
            self._html(200, vue_tableau(self.base, session, params, message=self._message(params)))
            return
        if chemin == "/clients/nouveau":
            self._html(200, vue_nouveau(self.base, session, message=self._message(params)))
            return
        if chemin == "/journal":
            self._html(200, vue_journal(self.base, session, message=self._message(params)))
            return
        if chemin == "/parametres":
            self._html(200, vue_parametres(self.base, session, message=self._message(params)))
            return
        m = re.fullmatch(r"/clients/(\d+)", chemin)
        if m:
            client = self.base.obtenir_client(int(m.group(1)))
            if client is None:
                self._rediriger(self._url_message("/", "Client introuvable.", "err"))
                return
            self._html(200, vue_client(self.base, client, session, message=self._message(params)))
            return
        m = re.fullmatch(r"/clients/(\d+)/modifier", chemin)
        if m:
            client = self.base.obtenir_client(int(m.group(1)))
            if client is None:
                self._rediriger(self._url_message("/", "Client introuvable.", "err"))
                return
            self._html(200, vue_modifier(client, session))
            return
        self._page_erreur(404, "Page introuvable", "L'adresse demandée n'existe pas.", session)

    def _traiter_post(self):
        analyse = urlparse(self.path)
        chemin = analyse.path

        if chemin in ("/api/activer", "/api/verifier"):
            self._api(chemin)
            return
        if chemin == "/connexion":
            self._post_connexion()
            return
        if chemin == "/deconnexion":
            self._rediriger("/connexion")
            return

        session = self._exiger_admin()
        if session is None:
            return
        formulaire = self._lire_formulaire()
        if not self._csrf_ok(session, formulaire):
            self._html(400, _layout("Requête invalide", (
                '<div class="card" style="max-width:560px;margin:40px auto;text-align:center">'
                "<h1>Session expirée</h1><p class=\"muted\">Votre session a expiré ou la page est trop ancienne. "
                "Rechargez la page et réessayez.</p>"
                '<p><a class="btn btn-outline" href="/">Retour à l\'accueil</a></p></div>'
            ), connecte=True, admin_nom=session.get("utilisateur", "")))
            return

        if chemin == "/clients/nouveau":
            self._post_nouveau(session, formulaire)
            return
        if chemin == "/parametres":
            self._post_parametres(session, formulaire)
            return
        m = re.fullmatch(r"/clients/(\d+)/action", chemin)
        if m:
            self._post_action(session, int(m.group(1)), formulaire)
            return
        m = re.fullmatch(r"/clients/(\d+)/modifier", chemin)
        if m:
            self._post_modifier(session, int(m.group(1)), formulaire)
            return
        self._page_erreur(404, "Page introuvable", "L'adresse demandée n'existe pas.", session)

    # ----- API clients ----------------------------------------------------

    def _api(self, chemin: str):
        donnees = self._lire_json()
        if donnees is None:
            self._json(400, {"erreur": "Requête invalide (JSON attendu)."})
            return
        cle = donnees.get("cle", "")
        appareil = donnees.get("appareil", "")
        appareil_nom = donnees.get("appareil_nom", "")
        version = donnees.get("version", "")
        if not all(isinstance(v, str) for v in (cle, appareil, appareil_nom, version)):
            self._json(400, {"erreur": "Paramètres invalides."})
            return
        if chemin == "/api/activer":
            code, corps = self.base.repondre_activation(cle, appareil, appareil_nom, version, self._ip_client())
        else:
            code, corps = self.base.repondre_verification(cle, appareil, appareil_nom, version, self._ip_client())
        self._json(code, corps)

    # ----- console admin --------------------------------------------------

    def _post_connexion(self):
        formulaire = self._lire_formulaire()
        utilisateur = (formulaire.get("utilisateur", "") or "").strip()
        mot_de_passe = formulaire.get("mot_de_passe", "") or ""
        if not self.base.verifier_admin(utilisateur, mot_de_passe):
            self._html(200, vue_connexion(erreur="Identifiant ou mot de passe incorrect."))
            return
        jeton, _session = self._creer_session()
        self._rediriger("/", [self._cookie_session(jeton)])

    def _post_nouveau(self, session: dict, formulaire: dict):
        valeurs = {
            "nom": formulaire.get("nom", "").strip(),
            "entreprise": formulaire.get("entreprise", "").strip(),
            "telephone": formulaire.get("telephone", "").strip(),
            "email": formulaire.get("email", "").strip(),
            "mois": formulaire.get("mois", "1").strip(),
            "montant": formulaire.get("montant", "").strip(),
            "message": formulaire.get("message", "").strip(),
            "notes": formulaire.get("notes", "").strip(),
        }
        try:
            if not valeurs["nom"]:
                raise ValueError("Le nom du client est obligatoire.")
            try:
                mois = int(valeurs["mois"])
            except ValueError:
                raise ValueError("Durée d'abonnement invalide.") from None
            if mois < 1 or mois > 120:
                raise ValueError("La durée doit être comprise entre 1 et 120 mois.")
            montant = 0.0
            if valeurs["montant"]:
                try:
                    montant = float(valeurs["montant"].replace(",", "."))
                except ValueError:
                    raise ValueError("Le montant encaissé est invalide.") from None
                if montant < 0:
                    raise ValueError("Le montant encaissé ne peut pas être négatif.")
            client = self.base.creer_client(
                valeurs["nom"], valeurs["entreprise"], valeurs["telephone"], valeurs["email"], mois=mois,
                message=valeurs["message"], notes=valeurs["notes"],
            )
            if montant > 0:
                self.base.enregistrer_paiement(client["id"], montant, 0, note="Paiement initial", prolonger=False)
        except ValueError as exc:
            self._html(200, vue_nouveau(self.base, session, valeurs, erreur=str(exc)))
            return
        message = (f"Client « {client['nom']} » créé. Clé d'activation : {client['cle']} — "
                   f"abonnement jusqu'au {date_fr(client['date_expiration'])}.")
        self._rediriger(self._url_message(f"/clients/{client['id']}", message, "ok"))

    def _post_action(self, session: dict, client_id: int, formulaire: dict):
        client = self.base.obtenir_client(client_id)
        if client is None:
            self._rediriger(self._url_message("/", "Client introuvable.", "err"))
            return
        action = (formulaire.get("action", "") or "").strip()
        retour = f"/clients/{client_id}"
        if action == "paiement":
            try:
                montant = float((formulaire.get("montant", "") or "0").replace(",", "."))
                mois = int(formulaire.get("mois", "0") or "0")
            except ValueError:
                self._rediriger(self._url_message(retour, "Montant ou durée invalide.", "err"))
                return
            if montant < 0 or mois < 0 or mois > 120:
                self._rediriger(self._url_message(retour, "Montant ou durée invalide.", "err"))
                return
            reactiver = formulaire.get("reactiver", "") == "1"
            maj = self.base.enregistrer_paiement(
                client_id, montant, mois, note=formulaire.get("note", ""), reactiver=reactiver,
            )
            message = (f"Paiement enregistré. Nouvelle expiration : {date_fr(maj['date_expiration'])}"
                       + (" — client réactivé." if client["statut"] == "suspendu" and reactiver else "."))
            self._rediriger(self._url_message(retour, message, "ok"))
            return
        if action == "suspendre":
            self.base.suspendre(client_id, formulaire.get("message", ""))
            self._rediriger(self._url_message(
                retour, "Abonnement suspendu : le logiciel du client sera bloqué à sa prochaine vérification.", "ok"))
            return
        if action == "reactiver":
            self.base.reactiver(client_id, formulaire.get("message", ""))
            self._rediriger(self._url_message(retour, "Abonnement réactivé : le client peut réutiliser le logiciel.", "ok"))
            return
        if action == "liberer":
            self.base.liberer_appareil(client_id)
            self._rediriger(self._url_message(
                retour, "Appareil libéré : le client peut activer sa clé sur un autre ordinateur.", "ok"))
            return
        if action == "supprimer":
            self.base.supprimer_client(client_id)
            self._rediriger(self._url_message("/", f"Client « {client['nom']} » supprimé : sa clé est désormais bloquée.", "ok"))
            return
        self._rediriger(self._url_message(retour, "Action inconnue.", "err"))

    def _post_modifier(self, session: dict, client_id: int, formulaire: dict):
        client = self.base.obtenir_client(client_id)
        if client is None:
            self._rediriger(self._url_message("/", "Client introuvable.", "err"))
            return
        valeurs = {
            "nom": formulaire.get("nom", "").strip(),
            "entreprise": formulaire.get("entreprise", "").strip(),
            "telephone": formulaire.get("telephone", "").strip(),
            "email": formulaire.get("email", "").strip(),
            "date_expiration": (formulaire.get("date_expiration", "") or "").strip(),
            "message": formulaire.get("message", "").strip(),
            "notes": formulaire.get("notes", "").strip(),
        }
        try:
            if not valeurs["nom"]:
                raise ValueError("Le nom du client est obligatoire.")
            try:
                date.fromisoformat(valeurs["date_expiration"])
            except ValueError:
                raise ValueError("La date d'expiration est invalide.") from None
            self.base.modifier_client(
                client_id, valeurs["nom"], valeurs["entreprise"], valeurs["telephone"], valeurs["email"],
                valeurs["date_expiration"], valeurs["message"], valeurs["notes"],
            )
        except ValueError as exc:
            self._html(200, vue_modifier(client, session, valeurs, erreur=str(exc)))
            return
        self._rediriger(self._url_message(f"/clients/{client_id}", "Fiche client mise à jour.", "ok"))

    def _post_parametres(self, session: dict, formulaire: dict):
        actuel = formulaire.get("actuel", "")
        nouveau = formulaire.get("nouveau", "")
        confirmation = formulaire.get("confirmation", "")
        if not self.base.verifier_admin(self.base.nom_admin(), actuel):
            self._html(200, vue_parametres(self.base, session, erreur="Le mot de passe actuel est incorrect."))
            return
        if len(nouveau) < 6:
            self._html(200, vue_parametres(self.base, session, erreur="Le nouveau mot de passe doit contenir au moins 6 caractères."))
            return
        if nouveau != confirmation:
            self._html(200, vue_parametres(self.base, session, erreur="Les deux nouveaux mots de passe ne correspondent pas."))
            return
        self.base.definir_mot_de_passe_admin(nouveau)
        self._rediriger(self._url_message("/parametres", "Mot de passe administrateur modifié.", "ok"))


# ===== Lancement =============================================================


def construire_serveur(base: BaseLicences, host: str = "127.0.0.1", port: int = 8765,
                       verbeux: bool = False) -> ServeurLicences:
    serveur = ServeurLicences((host, port), base)
    serveur.verbeux = verbeux
    return serveur


def main(argv=None) -> int:
    dossier = Path(__file__).resolve().parent
    analyseur = argparse.ArgumentParser(description="Serveur de licences StockPro (console web + API).")
    analyseur.add_argument("--host", default="127.0.0.1",
                           help="adresse d'écoute (127.0.0.1 en local ; 0.0.0.0 derrière un proxy ou un tunnel)")
    analyseur.add_argument("--port", type=int, default=8765, help="port d'écoute (8765 par défaut)")
    analyseur.add_argument("--db", default=str(dossier / "donnees" / "licences.db"),
                           help="fichier SQLite des licences (par défaut : donnees/licences.db)")
    analyseur.add_argument("--mot-de-passe", default=None,
                           help="définit (ou réinitialise) le mot de passe administrateur puis quitte")
    analyseur.add_argument("--verbeux", action="store_true", help="affiche chaque requête HTTP dans la console")
    analyseur.add_argument("--ouvrir", action="store_true", help="ouvre la console dans le navigateur au démarrage")
    args = analyseur.parse_args(argv)

    base = BaseLicences(args.db)
    if args.mot_de_passe is not None:
        if len(args.mot_de_passe) < 6:
            print("Le mot de passe doit contenir au moins 6 caractères.", file=sys.stderr)
            return 1
        base.definir_mot_de_passe_admin(args.mot_de_passe)
        print(f"Mot de passe administrateur défini pour « {base.nom_admin()} ».")
        return 0

    serveur = construire_serveur(base, args.host, args.port, args.verbeux)
    hote, port = serveur.server_address[0], serveur.server_address[1]
    affiche = "127.0.0.1" if hote in ("0.0.0.0", "::") else hote
    print("=" * 62)
    print("  Serveur de licences StockPro")
    print("=" * 62)
    print(f"  Console administrateur : http://{affiche}:{port}/")
    print(f"  API pour StockPro      : http://{affiche}:{port}/api/activer  et  /api/verifier")
    print(f"  Base de données        : {base.chemin}")
    print(f"  Identifiant admin      : {base.nom_admin()}")
    if base.mot_de_passe_par_defaut():
        print("  Mot de passe           : admin  (À CHANGER dans Paramètres dès la première connexion !)")
    else:
        print("  Mot de passe           : (celui que vous avez défini)")
    if hote == "127.0.0.1":
        print("  Écoute locale uniquement. Pour un accès réseau/Internet : --host 0.0.0.0")
        print("  derrière un reverse proxy HTTPS ou un tunnel (voir GUIDE_LICENCES.md).")
    print("  Arrêt : Ctrl+C")
    print("=" * 62, flush=True)
    if args.ouvrir:
        threading.Timer(0.9, lambda: webbrowser.open(f"http://{affiche}:{port}/")).start()
    try:
        serveur.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt du serveur de licences.")
    finally:
        serveur.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

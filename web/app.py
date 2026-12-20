"""Démo web : Alice et Bob s'écrivent en passant par l'annuaire.

Lancement : flask --app web.app run
Aucune crypto ici, la page ne fait qu'appeler cipherchat.
"""

from dataclasses import replace

from flask import Flask, redirect, render_template_string, request

from cipherchat.identity import Identity
from cipherchat.message import decrypt_message, encrypt_message
from cipherchat.ratchet import SymmetricRatchet, derive_initial_chain_key
from cipherchat.session import SessionError, accept_session, derive_root_key, dh, initiate_session

app = Flask(__name__)
state = {}  # une seule conversation, gardée en mémoire

DIRECTIONS = ("alice>bob", "bob>alice")

PAGE = """
<!doctype html>
<title>CipherChat</title>
<style>
  body { font-family: sans-serif; margin: 2em; }
  .cols { display: flex; gap: 1em; }
  .cols > div { flex: 1; border: 1px solid #ccc; padding: 0 1em; }
  code { word-break: break-all; }
  .alert { color: #b00; }
</style>

{% macro actor(name) %}
<div>
  <h2>{{ name|capitalize }}</h2>
  <form method="post" action="/send">
    <input type="hidden" name="sender" value="{{ name }}">
    <input name="text" placeholder="Message" required>
    <button>Envoyer</button>
  </form>
  {% for m in messages %}
  {% if m.sender == name %}
  <p>envoyé n° {{ m.envelope.message_number }} : {{ m.text }}<br>
     clef de chaîne : <code>{{ m.chain }}...</code></p>
  {% else %}
  <p>reçu n° {{ m.envelope.message_number }} : {{ m.received }}</p>
  {% endif %}
  {% endfor %}
</div>
{% endmacro %}

<h1>CipherChat</h1>

<form method="post" action="/session">
  <label><input type="checkbox" name="malicious" {{ "checked" if malicious }}> Annuaire malveillant</label>
  <label><input type="checkbox" name="no_verify" {{ "checked" if no_verify }}> Client sans vérification de signature</label>
  <button>Ouvrir une session</button>
</form>

{% if error %}<p class="alert">Session refusée : {{ error }}</p>{% endif %}

{% if alice %}
<div class="cols">
  {{ actor("alice") }}
  <div>
    <h2>Annuaire{{ " (Mallory)" if malicious }}</h2>
    {% for m in messages %}
    <p>{{ m.envelope.sender }} vers {{ m.envelope.recipient }}, n° {{ m.envelope.message_number }}<br>
       <code>{{ m.envelope.ciphertext }}</code>
       {% if m.mallory %}<br><span class="alert">Mallory lit : {{ m.mallory }}</span>{% endif %}</p>
    {% endfor %}
  </div>
  {{ actor("bob") }}
</div>
{% endif %}
"""


def channel(root_key: bytes) -> dict:
    """Un Ratchet par sens de la conversation."""
    return {d: SymmetricRatchet(derive_initial_chain_key(root_key, d)) for d in DIRECTIONS}


def open_session(malicious: bool, no_verify: bool) -> None:
    """Alice ouvre une session avec Bob. L'annuaire malveillant remplace la prekey."""
    bob, mallory = Identity.generate(), Identity.generate()
    bundle = bob.public_bundle()
    if malicious:
        bundle = replace(bundle, prekey=mallory.prekey_public)
    state.clear()
    state.update(malicious=malicious, no_verify=no_verify, messages=[])
    try:
        root_key, ephemeral_public = initiate_session(bundle, verify_prekey=not no_verify)
    except SessionError as error:
        state["error"] = str(error)
        return
    state["alice"] = channel(root_key)
    if not malicious:
        state["bob"] = channel(accept_session(bob, ephemeral_public))
        return
    # Mallory a la prekey privée, le reste est public : elle retrouve la clef d'Alice
    secret = dh(mallory.prekey, ephemeral_public)
    stolen = derive_root_key(secret, bob.identity_public, ephemeral_public, mallory.prekey_public)
    # puis elle ouvre sa propre session avec Bob, qui ne vérifie pas qui lui écrit
    relay_key, relay_public = initiate_session(bob.public_bundle())
    state["bob"] = channel(accept_session(bob, relay_public))
    state["mallory"] = {"alice": channel(stolen), "bob": channel(relay_key)}


def receive(ratchet: SymmetricRatchet, envelope: dict) -> str:
    _, key = ratchet.next_message_key()
    return decrypt_message(key, envelope)


@app.get("/")
def index():
    return render_template_string(PAGE, **state)


@app.post("/session")
def new_session():
    open_session("malicious" in request.form, "no_verify" in request.form)
    return redirect("/")


@app.post("/send")
def send():
    sender = request.form["sender"]
    if "alice" in state and sender in ("alice", "bob"):
        recipient = "bob" if sender == "alice" else "alice"
        direction = f"{sender}>{recipient}"
        text = request.form["text"]
        ratchet = state[sender][direction]
        number, key = ratchet.next_message_key()
        envelope = encrypt_message(key, text, sender, recipient, number)
        message = {
            "sender": sender,
            "text": text,
            "chain": ratchet.get_current_chain_key().hex()[:16],
            "envelope": envelope,  # ce que voit l'annuaire
        }
        if "mallory" in state:
            # Mallory déchiffre, lit, puis rechiffre pour le destinataire
            message["mallory"] = receive(state["mallory"][sender][direction], envelope)
            _, key = state["mallory"][recipient][direction].next_message_key()
            envelope = encrypt_message(key, message["mallory"], sender, recipient, number)
        message["received"] = receive(state[recipient][direction], envelope)
        state["messages"].append(message)
    return redirect("/")

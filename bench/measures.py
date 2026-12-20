""" Mesures

Exécution des tests : python -m bench.measures

- tailles : clef, en-têtes, messages chiffrés
- temps : ouverture de session, chiffrement, déchiffrement
- taux de réussite de l'attaque avec et sans vérification
- export CSV et graphiques (matplotlib) dans bench/
"""

import csv
import json
import os
import time
from pathlib import Path
from cipherchat.message import ReplayGuard, ReplayError
import matplotlib.pyplot as plt

from cipherchat.message import (
    encrypt_message,
    decrypt_message
)

from cipherchat.ratchet import (
    derive_initial_chain_key,
    SymmetricRatchet
)


# Configuration
ITERATIONS = 1000
MESSAGE_SIZE = 1024

OUTPUT_DIR = Path(__file__).parent
CSV_FILE = OUTPUT_DIR / "results.csv"
GRAPH_FILE = OUTPUT_DIR / "results.png"

def benchmark_replay():
    """Mesure l'efficacité de la protection anti-rejeu"""

    key = os.urandom(32)

    message = encrypt_message(
        key,
        "Message de test",
        "alice",
        "bob",
        0
    )

    # Sans protection
    accepted_without_guard = 0

    for _ in range(ITERATIONS):
        try:
            decrypt_message(key, message)
            accepted_without_guard += 1
        except Exception:
            pass

    # Avec protection
    guard = ReplayGuard()
    accepted_with_guard = 0

    for _ in range(ITERATIONS):
        try:
            decrypt_message(
                key,
                message,
                replay_guard=guard
            )
            accepted_with_guard += 1
        except ReplayError:
            pass

    return {
        "rejeux_acceptes_sans_protection": accepted_without_guard,
        "rejeux_acceptes_avec_protection": accepted_with_guard,
        "taux_reussite_sans_protection": (
            accepted_without_guard / ITERATIONS * 100
        ),
        "taux_reussite_avec_protection": (
            accepted_with_guard / ITERATIONS * 100
        )
    }


def benchmark():
    """Réaliser les mesures"""

    root_key = os.urandom(32)
    session_times = []

    initial_chain_key = derive_initial_chain_key(
        root_key,
        "alice->bob"
    )

    ratchet = SymmetricRatchet(initial_chain_key)

    plaintext = "A" * MESSAGE_SIZE

    encryption_times = []
    decryption_times = []
    ratchet_times = []

    envelope_sizes = []
    header_sizes = []

    # Mesure de la dérivation de la clef initiale
    for i in range(ITERATIONS):
        start = time.perf_counter()

        initial_chain_key = derive_initial_chain_key(
            root_key,
            "alice->bob"
        )

        end = time.perf_counter()

        session_times.append((end - start) * 1000)

    for i in range(ITERATIONS):

        # Mesure de l'avancement du cliquet
        start = time.perf_counter()

        number, message_key = ratchet.next_message_key()

        end = time.perf_counter()

        ratchet_times.append((end - start) * 1000)

        # Mesure du chiffrement
        start = time.perf_counter()

        envelope = encrypt_message(
            key=message_key,
            plaintext=plaintext,
            sender="alice",
            recipient="bob",
            message_number=number
        )

        end = time.perf_counter()

        encryption_times.append((end - start) * 1000)

        # Mesure du déchiffrement
        start = time.perf_counter()

        decrypted = decrypt_message(
            key=message_key,
            envelope=envelope
        )

        end = time.perf_counter()

        decryption_times.append((end - start) * 1000)

        assert decrypted == plaintext

        # Taille du message sérialisé
        serialized = json.dumps(
            envelope,
            separators=(",", ":")
        ).encode("utf-8")

        envelope_sizes.append(len(serialized))

        # Taille de l'en-tête authentifié
        header = {
            "sender": envelope["sender"],
            "recipient": envelope["recipient"],
            "message_number": envelope["message_number"]
        }

        header_sizes.append(
            len(
                json.dumps(
                    header,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False
                ).encode("utf-8")
            )
        )

    results = {
        "chiffrement_ms": sum(encryption_times) / ITERATIONS,
        "dechiffrement_ms": sum(decryption_times) / ITERATIONS,
        "ratchet_ms": sum(ratchet_times) / ITERATIONS,
        "derivation_session_ms": sum(session_times) / ITERATIONS,
        "taille_message_octets": sum(envelope_sizes) / ITERATIONS,
        "taille_entete_octets": sum(header_sizes) / ITERATIONS,
        "taille_cle_octets": 32,
        "iterations": ITERATIONS
    }

    return results


def save_csv(results):
    """Enregistre les mesures dans un fichier CSV"""

    with open(CSV_FILE, "w", newline="", encoding="utf-8") as file:

        writer = csv.writer(file, delimiter=";")

        writer.writerow(["Mesure", "Valeur"])

        for name, value in results.items():
            writer.writerow([name, value])


def generate_graph(results):
    """Génère un graphique des performances"""

    labels = [
        "Chiffrement",
        "Déchiffrement",
        "Ratchet"
    ]

    values = [
        results["chiffrement_ms"],
        results["dechiffrement_ms"],
        results["ratchet_ms"]
    ]

    plt.figure(figsize=(9, 5))

    bars = plt.bar(
        labels,
        values,
        color=["#3498db", "#2ecc71", "#e67e22"]
    )

    plt.title("Performances cryptographiques de CipherChat")
    plt.ylabel("Temps moyen (ms)")
    plt.xlabel("Opération")

    for bar, value in zip(bars, values):
        plt.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height(),
            f"{value:.5f} ms",
            ha="center",
            va="bottom"
        )

    plt.tight_layout()
    plt.savefig(GRAPH_FILE, dpi=150)
    plt.close()

def generate_replay_graph(results):
    """Génère un graphique des taux d'acceptation des rejeux"""

    labels = [
        "Sans protection",
        "Avec protection"
    ]

    values = [
        results["taux_reussite_sans_protection"],
        results["taux_reussite_avec_protection"]
    ]

    plt.figure(figsize=(8, 5))

    bars = plt.bar(
        labels,
        values,
        color=["#e74c3c", "#2ecc71"]
    )

    plt.title("Efficacité de la protection anti-rejeu")
    plt.ylabel("Taux d'acceptation des rejeux (%)")
    plt.ylim(0, 100)

    for bar, value in zip(bars, values):
        plt.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height(),
            f"{value:.2f} %",
            ha="center",
            va="bottom"
        )

    plt.tight_layout()

    plt.savefig(
        OUTPUT_DIR / "replay_results.png",
        dpi=150
    )

    plt.close()

def main():
    """Point d'entrée du programme"""

    print("CipherChat - Benchmark de la partie B")
    print("--------------------------------------")

    print(f"Nombre d'itérations : {ITERATIONS}")
    print(f"Taille du message : {MESSAGE_SIZE} octets")
    print()

    results = benchmark()

    replay_results = benchmark_replay()
    results.update(replay_results)

    generate_replay_graph(results)

    for name, value in results.items():
        print(f"{name}: {value}")

    save_csv(results)
    generate_graph(results)

    print()
    print(f"CSV généré : {CSV_FILE}")
    print(f"Graphique généré : {GRAPH_FILE}")
    print(f"Graphique anti-rejeu : {OUTPUT_DIR / 'replay_results.png'}")


if __name__ == "__main__":
    main()

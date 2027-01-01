"""Postal addresses of Germany, France, Italy, Spain, the Netherlands and Poland are replaced and restored.

The proxy tests send a request through the proxy to a stub provider and read what it received, or what the client
got back. Every person, street and house number is made up. Numbers with a capitalised word beside them that are no
address (a rank, a road, a chapter, a version) are sent as written.
"""

from __future__ import annotations

import json
import re
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from llm_shield_proxy.api.main import app
from llm_shield_proxy.core.config import settings
from llm_shield_proxy.engines import european_addresses
from llm_shield_proxy.engines.pii_engine import pii_engine
from llm_shield_proxy.engines.vault import Vault

OPENAI_CHAT = "https://api.openai.com/v1/chat/completions"
BYOK = {"Authorization": "Bearer sk-proj-abc123"}
ANTHROPIC_KEY = "sk-" + "ant-" + "api03-" + "european-addresses-test"

client = TestClient(app)

# country -> (text, the address in it)
ADDRESSES = {
    "de": [
        ("Ich wohne in der Lindenstraße 12.", "Lindenstraße 12"),
        ("Bitte an Lindenstraße 12, 10115 Berlin schicken.", "Lindenstraße 12, 10115 Berlin"),
        ("Erika Beispiel\nGoethestr. 5a\n80331 München", "Goethestr. 5a\n80331 München"),
        ("Lieferadresse: Karl-Marx-Allee 34, 10178 Berlin", "Karl-Marx-Allee 34, 10178 Berlin"),
        ("Treffpunkt Berliner Straße 7 um 18 Uhr", "Berliner Straße 7"),
        ("Am Alten Markt 3, 18055 Rostock", "Am Alten Markt 3, 18055 Rostock"),
        ("Unter den Birken 77\n14195 Berlin", "Unter den Birken 77\n14195 Berlin"),
        ("Prof.-Dr.-Beispiel-Str. 14-16, 99084 Erfurt", "Prof.-Dr.-Beispiel-Str. 14-16, 99084 Erfurt"),
        ("An der alten Mühle 7, D-60311 Frankfurt am Main", "An der alten Mühle 7, D-60311 Frankfurt am Main"),
        ("HAUPTSTRASSE 21, 50667 KÖLN", "HAUPTSTRASSE 21, 50667 KÖLN"),
        ("Sie zog in die Kurze Gasse 4 b um.", "Kurze Gasse 4 b"),
        ("Kontakt: Tempelhofer Ufer 12, 3. OG, 10963 Berlin", "Tempelhofer Ufer 12, 3. OG, 10963 Berlin"),
        ("Paket für Rosenweg 8 ist da", "Rosenweg 8"),
        ("{\"name\": \"E. Beispiel\", \"adresse\": \"Am Hang 2\"}", "Am Hang 2"),
        ("meine adresse ist lindenstraße 12", "lindenstraße 12"),
        ("Straße des 17. Juni 112, 10623 Berlin", "Straße des 17. Juni 112, 10623 Berlin"),
        ("Silcherstraße 20,1964,8", "Silcherstraße 20"),
        ("an mozartstr. 33, 86152 augsburg, danke", "mozartstr. 33, 86152 augsburg"),
        ("die Praxis Am Hang 2 zieht um", "Am Hang 2"),
    ],
    "fr": [
        ("J'habite au 12 rue de la Paix.", "12 rue de la Paix"),
        ("12, rue Victor-Hugo, 69002 Lyon", "12, rue Victor-Hugo, 69002 Lyon"),
        ("Mme Exemple\n5 bis avenue des Tilleuls\n75012 PARIS", "5 bis avenue des Tilleuls\n75012 PARIS"),
        ("Livrer au 34 bd Voltaire svp", "34 bd Voltaire"),
        ("7 place du Marché, 13001 Marseille", "7 place du Marché, 13001 Marseille"),
        ("Adresse : 3 impasse des Lilas, bât. B, 31000 Toulouse", "3 impasse des Lilas, bât. B, 31000 Toulouse"),
        ("RDV 18 quai Saint-Michel demain", "18 quai Saint-Michel"),
        ("45 AVENUE JEAN JAURES 92100 BOULOGNE", "45 AVENUE JEAN JAURES 92100 BOULOGNE"),
        ("elle vit 9 rue des lilas depuis mai", "9 rue des lilas"),
        ("22 rue du 8 mai 1945, 59000 Lille", "22 rue du 8 mai 1945, 59000 Lille"),
        ("2 chemin de l'Étang, F-44000 Nantes", "2 chemin de l'Étang, F-44000 Nantes"),
        ("16 allée de Beauséjour\n33000 Bordeaux Cedex", "16 allée de Beauséjour\n33000 Bordeaux Cedex"),
        ("{\"adresse\": \"8 lieu-dit Les Ormes\"}", "8 lieu-dit Les Ormes"),
        ("101 av. du Général Exemple, 06000 Nice", "101 av. du Général Exemple, 06000 Nice"),
        ("au 33 rue victor hugo, 37000 tours stp", "33 rue victor hugo, 37000 tours"),
    ],
    "it": [
        ("Abito in via Roma 12.", "via Roma 12"),
        ("Via Giuseppe Garibaldi, 45, 20121 Milano (MI)", "Via Giuseppe Garibaldi, 45, 20121 Milano (MI)"),
        ("Sig.ra Esempio\nViale della Repubblica 5/B\n50121 Firenze FI", "Viale della Repubblica 5/B\n50121 Firenze FI"),
        ("Spedire a Piazza del Popolo n. 3", "Piazza del Popolo n. 3"),
        ("Corso Italia, 88 - 10121 Torino", "Corso Italia, 88 - 10121 Torino"),
        ("vicolo dei Gelsi 2, 37121 Verona", "vicolo dei Gelsi 2, 37121 Verona"),
        ("P.zza San Marco 14, 30124 Venezia", "P.zza San Marco 14, 30124 Venezia"),
        ("Largo Augusto 7, scala B, int. 9, 20122 Milano", "Largo Augusto 7, scala B, int. 9, 20122 Milano"),
        ("residente in Via XX Settembre 31", "Via XX Settembre 31"),
        ("VIA DANTE 6, 24121 BERGAMO", "VIA DANTE 6, 24121 BERGAMO"),
        ("Via Kennedy, 19, 70124 Bari", "Via Kennedy, 19, 70124 Bari"),
        ("Strada delle Vigne 10, 53100 Siena", "Strada delle Vigne 10, 53100 Siena"),
        ("{\"indirizzo\": \"Borgo Vecchio 11\"}", "Borgo Vecchio 11"),
        ("Ci vediamo in Via dell'Università 1 alle 9", "Via dell'Università 1"),
        ("sede in Strada Vecchia della Fornace 5", "Strada Vecchia della Fornace 5"),
    ],
    "es": [
        ("Vivo en la calle Mayor 12.", "calle Mayor 12"),
        ("Calle de Alcalá, 45, 28014 Madrid", "Calle de Alcalá, 45, 28014 Madrid"),
        ("Sra. Ejemplo\nC/ Olmo, 8, 3º B\n28012 Madrid", "C/ Olmo, 8, 3º B\n28012 Madrid"),
        ("Avda. de la Constitución 21, 41001 Sevilla", "Avda. de la Constitución 21, 41001 Sevilla"),
        ("Enviar a Plaza de España nº 4", "Plaza de España nº 4"),
        ("Paseo de la Castellana 100, 28046 Madrid", "Paseo de la Castellana 100, 28046 Madrid"),
        ("Avenida del Puerto, 33, 2º izquierda, 46021 Valencia", "Avenida del Puerto, 33, 2º izquierda, 46021 Valencia"),
        ("Travesía San Mateo 5", "Travesía San Mateo 5"),
        ("CALLE REAL 17, 15003 A CORUÑA", "CALLE REAL 17, 15003 A CORUÑA"),
        ("Carrer de Mallorca, 210, 08008 Barcelona", "Carrer de Mallorca, 210, 08008 Barcelona"),
        ("Camino de los Olivos 6, 18008 Granada", "Camino de los Olivos 6, 18008 Granada"),
        ("C/Sol 3, bajo A, 37001 Salamanca", "C/Sol 3, bajo A, 37001 Salamanca"),
        ("{\"direccion\": \"Barrio Nuevo 14\"}", "Barrio Nuevo 14"),
        ("Ronda de Toledo, 2, 28005 Madrid", "Ronda de Toledo, 2, 28005 Madrid"),
        ("Avda. del Deporte s/n, 28921 Alcorcón", "Avda. del Deporte s/n, 28921 Alcorcón"),
    ],
    "nl": [
        ("Ik woon op de Keizersgracht 123.", "Keizersgracht 123"),
        ("Dorpsstraat 12, 1012 AB Amsterdam", "Dorpsstraat 12, 1012 AB Amsterdam"),
        ("Mevr. Voorbeeld\nStationsweg 4-A\n3511ED Utrecht", "Stationsweg 4-A\n3511ED Utrecht"),
        ("Bezorgen bij Prins Hendrikkade 21 graag", "Prins Hendrikkade 21"),
        ("Jan van Voorbeeldstraat 8 II, 1056 GH Amsterdam", "Jan van Voorbeeldstraat 8 II, 1056 GH Amsterdam"),
        ("Laan van Meerzicht 55, 2517 AK Den Haag", "Laan van Meerzicht 55, 2517 AK Den Haag"),
        ("Lange Voorhout 5\n2514 EA 's-Gravenhage", "Lange Voorhout 5\n2514 EA 's-Gravenhage"),
        ("Het pakket ligt op Beukenlaan 31a", "Beukenlaan 31a"),
        ("KERKSTRAAT 9, 5611 GH EINDHOVEN", "KERKSTRAAT 9, 5611 GH EINDHOVEN"),
        ("Oude Markt 2, 7511 GA Enschede", "Oude Markt 2, 7511 GA Enschede"),
        ("Burgemeester de Vriesplein 1 is dicht", "Burgemeester de Vriesplein 1"),
        ("Zeedijk 40 bis, NL-3011 AA Rotterdam", "Zeedijk 40 bis, NL-3011 AA Rotterdam"),
        ("{\"adres\": \"De Hoef 17\"}", "De Hoef 17"),
        ("stuur het naar kerkstraat 12", "kerkstraat 12"),
        ("woning Nicolaas Beetsstraat 17, 3511 HD Utrecht", "Nicolaas Beetsstraat 17, 3511 HD Utrecht"),
    ],
    "pl": [
        ("Mieszkam przy ul. Lipowej 12.", "ul. Lipowej 12"),
        ("ul. Marszałkowska 12/5, 00-590 Warszawa", "ul. Marszałkowska 12/5, 00-590 Warszawa"),
        ("Anna Przykład\nul. Jana Pawła II 14 m. 5\n31-124 Kraków", "ul. Jana Pawła II 14 m. 5\n31-124 Kraków"),
        ("al. Jerozolimskie 65/79, 00-697 Warszawa", "al. Jerozolimskie 65/79, 00-697 Warszawa"),
        ("Spotkanie: plac Wolności 3", "plac Wolności 3"),
        ("os. Słoneczne 8/21, 61-614 Poznań", "os. Słoneczne 8/21, 61-614 Poznań"),
        ("ul. 3 Maja 17, 40-097 Katowice", "ul. 3 Maja 17, 40-097 Katowice"),
        ("ulica Długa 5A lok. 2", "ulica Długa 5A lok. 2"),
        ("UL. KWIATOWA 9, 80-001 GDAŃSK", "UL. KWIATOWA 9, 80-001 GDAŃSK"),
        ("Paczka na aleję Róż 4", "aleję Róż 4"),
        ("Rynek 21, 50-101 Wrocław", "Rynek 21, 50-101 Wrocław"),
        ("ul. gen. Przykładowskiego 30, 65-001 Zielona Góra", "ul. gen. Przykładowskiego 30, 65-001 Zielona Góra"),
        ("{\"adres\": \"Stara Wieś 7\"}", "Stara Wieś 7"),
        ("mieszka na ul. kwiatowej 3", "ul. kwiatowej 3"),
        ("Jesteśmy na Wolskiej 194 od roku", "Wolskiej 194"),
    ],
}

# Sent as written.
ORDINARY = [
    "Der FC steht nach dem Spiel auf Platz 3 der Tabelle.",
    "Die Bundesstraße 176 ist gesperrt, ebenso die Landesstraße 331.",
    "Im Jahr 2023, 15000 Besucher kamen.",
    "Filiale 3, 12000 Mitarbeiter",
    "Siehe Kapitel 4, Abschnitt 12 und Tabelle 7.",
    "Der Arbeitsplatz 14 ist frei, Parkplatz 22 auch.",
    "Käufer 3 und Verkäufer 4 einigten sich auf 250 Euro.",
    "Die Sanierung der Hauptstraße 2024 kostet 3 Millionen.",
    "Bahnsteig 5, Gleis 7, Wagen 12",
    "Umweg 3 km",
    "Artikel 5 Absatz 2 der Verordnung 2016/679",
    "Spring 5 und Engineering 3",
    "Der Radweg 7 führt nach Ulm.",
    "Adresse: siehe Seite 3",
    "Il y a 3 places de parking et 2 cours de français.",
    "Le quai 3 est fermé, voie 12.",
    "Le chapitre 12 de la route nationale 7",
    "En 2023, 15000 visiteurs.",
    "Il reste 1 place dans le train de 18 h.",
    "Article 32, paragraphe 1",
    "12 avenues et 3 boulevards",
    "1 rue commerçante",
    "Adresse : voir page 3",
    "Le 8 mai 1945",
    "Invia tutto via email 3 volte.",
    "Nel corso del 1994 ha vinto 12 partite.",
    "connesso via Bluetooth 5",
    "Il corso di Python 3 dura 12 ore.",
    "La strada statale 16 è chiusa.",
    "via libera a 30 progetti",
    "Articolo 7, comma 2",
    "Capitolo 12, pagina 45",
    "Un largo 3 metri",
    "Indirizzo: vedi pagina 3",
    "Salió a la calle durante 5 días.",
    "El capítulo 12, página 45",
    "La avenida tiene 3 carriles.",
    "En 2023, 15000 visitantes.",
    "una plaza de 30 metros",
    "artículo 32, apartado 1",
    "la carretera nacional 340",
    "Hay 2 plazas libres",
    "Dirección: ver página 3",
    "De snelweg A2 en Rijksweg 12 zijn dicht.",
    "Hoofdstuk 4, pagina 12",
    "In 2023, 15000 bezoekers",
    "iPad 3 en Notepad 3",
    "Onderweg 3 uur",
    "Artikel 5 lid 2",
    "Supermarkt 3 is open",
    "Adres: zie pagina 3",
    "Rozdział 4, strona 12",
    "W 2023 roku 15000 osób",
    "Smith et al. 2019, et al. Nature 12",
    "Artykuł 32 ust. 1",
    "ok. 30 osób",
    "Adres: patrz strona 3",
    "na placu 300 osób",
    "Connect via Bluetooth 5 or via USB 3.",
    "Sign in via Office 365.",
    "The os. Version 5 runs.",
    "Route 66 and Highway 1",
    "via Python 3.11 and via Kafka 3",
    "Phase 2, 10000 Users",
    "Plaza Suite 3 premiered in 1968.",
    "HTTP 200, 10115 Requests",
    "address: See Section 3",
    "Address: 10.193.76.5 on eth0",
    "RFC 7231, 65535 Ports",
    "Spring 5, Monitoring 3, String 1",
    "const via = Route 5; av. 12",
    "{\"address\": \"0x7ffe12ab\", \"port\": 5432}",
    "client.address = \"Server 12\"",
    "via(prctl(2))",
    "for i in range(12): street[i] = rue",
    "ALTER TABLE via ADD COLUMN corso INT DEFAULT 3;",
    "address,port,proto\n10.0.0.1,80,tcp\nlocalhost,443,tcp",
    "ul { margin: 0 12px } ol. li 3",
    "<ul> 12 </ul> pl. 3",
    "Ulica Konstytucji 3 Maja jest zamknięta.",
    "fondée en 493 av. J.-C. à Rome",
    "W 1885 r. Wielkopolanie",
    "la calle Pinto de 80 varas",
    "Er kam auf Platz 2 in England.",
    "na str. 1 gazety",
]

ROWS = [(country, text, address) for country, rows in ADDRESSES.items() for text, address in rows]


@pytest.fixture(autouse=True)
def placeholders(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", False)
    monkeypatch.setattr(settings, "ENABLE_RESPONSE_PII_REDACTION", False)
    monkeypatch.setattr(settings, "ENABLE_TIER2_ENTROPY", False)


def _sent(httpx_mock, messages, **more):
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": []})
    response = client.post("/v1/chat/completions", headers=BYOK, json={"model": "gpt-4o", "messages": messages, **more})
    assert response.status_code == 200, response.text
    return json.loads(httpx_mock.get_requests()[-1].content)


def _sent_text(text: str, httpx_mock) -> str:
    return _sent(httpx_mock, [{"role": "user", "content": text}])["messages"][0]["content"]


def _found(text: str):
    return [text[start:end] for start, end in european_addresses.find(text)]


@pytest.mark.parametrize("country, text, address", ROWS, ids=[f"{country} {address}" for country, _text, address in ROWS])
def test_an_address_is_replaced_whole(country, text, address, httpx_mock):
    """Each line of it: the line breaks stay."""
    sent = _sent_text(text, httpx_mock)

    assert re.sub(r"(\[POSTAL_ADDRESS_)\d\]", r"\g<1>1]", sent) == text.replace(
        address, "\n".join("[POSTAL_ADDRESS_1]" + "," * line.endswith(",") for line in address.split("\n"))
    )


@pytest.mark.parametrize("text", ORDINARY)
def test_a_number_beside_a_word_that_is_no_address_is_sent_as_written(text):
    assert _found(text) == []


def test_ordinary_text_goes_through_the_proxy_unchanged(httpx_mock):
    text = "\n".join(ORDINARY[:12])

    assert _sent_text(text, httpx_mock) == text


# --- Named by what stands around it -------------------------------------------------------------------


def test_the_cells_under_an_address_heading_are_replaced(httpx_mock):
    text = "name;strasse;plz\nBeispiel;Im Winkel 9;24103\nMuster;Am Hang 2;89073"

    sent = _sent_text(text, httpx_mock)

    assert sent == "name;strasse;plz\nBeispiel;[POSTAL_ADDRESS_2];24103\nMuster;[POSTAL_ADDRESS_1];89073"


@pytest.mark.parametrize("heading", ["adresse", "Indirizzo", "direcci\u00f3n", "adres", "Lieferadresse", "home_address", "street"])
def test_a_quoted_cell_with_commas_is_one_value(heading):
    text = f'id,{heading},city\n1,"Im Winkel 9, Hinterhaus",Kiel\n2,"Am Hang 2",Ulm'

    assert _found(text) == ["Im Winkel 9, Hinterhaus", "Am Hang 2"]


@pytest.mark.parametrize("heading", ["ip_address", "mac address", "email address", "address_count", "via"])
def test_another_kind_of_address_is_no_heading(heading):
    assert _found(f"id,{heading},port\n1,Server 12,80\n2,Im Winkel 9,81") == []


@pytest.mark.parametrize("field", ["adresse", "address", "indirizzo", "direccion", "adres", "strasse", "deliveryAddress"])
@pytest.mark.parametrize("ascii_only", [True, False], ids=["escaped letters", "letters"])
def test_a_field_named_like_an_address_is_read_in_tool_call_arguments(field, ascii_only, httpx_mock):
    arguments = json.dumps({"name": "E. B.", field: "An der M\u00fchle 7", "floor": 7}, ensure_ascii=ascii_only)
    call = {"id": "call_1", "type": "function", "function": {"name": "save", "arguments": arguments}}

    sent = _sent(
        httpx_mock,
        [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": None, "tool_calls": [call]},
            {"role": "tool", "tool_call_id": "call_1", "content": "ok"},
        ],
    )["messages"][1]["tool_calls"][0]["function"]["arguments"]

    assert json.loads(sent) == {"name": "E. B.", field: "[POSTAL_ADDRESS_1]", "floor": 7}


def test_a_field_named_like_an_address_is_read_in_a_typed_tool_input(httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, "UPSTREAM_BASE_URL", "https://api.anthropic.com")
    httpx_mock.add_response(method="POST", url="https://api.anthropic.com/v1/messages", json={"content": []})
    use = {"type": "tool_use", "id": "toolu_1", "name": "save", "input": {"adresse": "Am Hang 2", "titel": "Am Hang 2 und mehr"}}
    body = {
        "model": "claude-sonnet-4-5",
        "max_tokens": 10,
        "messages": [
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": [use]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "ok"}]},
        ],
    }

    response = client.post("/v1/messages", headers={"x-api-key": ANTHROPIC_KEY, "anthropic-version": "2023-06-01"}, json=body)

    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][1]["content"][0]["input"]
    assert sent["adresse"] == "[POSTAL_ADDRESS_1]", sent


def test_an_address_over_two_lines_of_json_text_keeps_the_text_valid(httpx_mock):
    text = json.dumps({"to": "E. Beispiel\nLindenstra\u00dfe 12\n10115 Berlin\nbitte klingeln"})

    sent = _sent_text(text, httpx_mock)

    assert json.loads(sent) == {"to": "E. Beispiel\n[POSTAL_ADDRESS_2]\n[POSTAL_ADDRESS_1]\nbitte klingeln"}


@pytest.mark.parametrize(
    "write",
    [str, lambda text: json.dumps(text, ensure_ascii=False), lambda text: "".join("+" + line for line in text.splitlines(True))],
    ids=["as it is", "string", "patch"],
)
@pytest.mark.parametrize("synthetic", [False, True])
def test_an_address_over_two_lines_comes_back_in_a_file(synthetic, write):
    """An agent writes the file as JSON text, as source code or as a patch."""
    text = "Kunden\n" + "\n\n".join(text for texts in ADDRESSES.values() for text, address in texts if "\n" in address)
    text += "\n12 Oak Street\nSpringfield, IL 62704\n\nPO Box 1234\nAustin, TX 78701-1234\n\n8 Elm Ave\nApt 4B\nNew York NY 10001\n"
    vault = Vault(synthetic=synthetic)
    sent = pii_engine.redact_text(text, vault)

    assert sent.count("\n") == text.count("\n") and not any("\n" in token for token in vault.token_to_original)
    assert vault.rehydrate(write(sent)) == write(text).replace("\u00ba", "o")


@pytest.mark.parametrize("address", [address for _country, _text, address in ROWS if address[0].isupper()])
def test_an_address_after_a_written_line_break_takes_none_of_it(address):
    for before in ("x\\n", "x\\r\\n", "x\\\\n", "1\\t", "x\\n+", "x\\\\n-", "x\n+", "-"):
        found = _found(before + address)

        assert not found or found[0][0] == address[0] or found[0] in address, found


def test_a_year_is_a_house_number_only_with_a_postcode():
    assert _found("Die Sanierung der Hauptstra\u00dfe 2024 beginnt.") == []
    assert _found("Hauptstra\u00dfe 2024, 10115 Berlin") == ["Hauptstra\u00dfe 2024, 10115 Berlin"]


@pytest.mark.parametrize("address", ["Goethestr. 5a\n80331 M\u00fcnchen", "12 Oak Street\nSpringfield, IL 62704", "8 Elm Ave, Apt 4B\nNew York, NY 10001"])
def test_an_address_over_two_lines_is_found_again_in_a_patch(address, httpx_mock):
    """An agent's own patch comes back in the next request, with the file before it."""
    patch = "".join("+" + line + "\n" for line in address.split("\n"))
    messages = [{"role": "user", "content": f"Ann\n{address}\n\nApt 4B"}, {"role": "assistant", "content": patch}, {"role": "user", "content": "go"}]
    httpx_mock.add_response(method="POST", url=OPENAI_CHAT, json={"choices": [{"message": {"content": "ok"}}]})

    client.post("/v1/chat/completions", headers={**BYOK, "X-Shield-Masking-Mode": "STRUCTURAL_TAG"}, json={"model": "gpt-4o", "messages": messages})

    first, second, _last = (one["content"] for one in json.loads(httpx_mock.get_requests()[-1].content)["messages"])
    lines = first.split("\n")[1:-2]
    assert len(lines) == address.count("\n") + 1 and all(re.fullmatch(r"\[POSTAL_ADDRESS_\d\]", line) for line in lines)
    assert first.endswith("\n\nApt 4B")
    assert second.split("\n") == [*("+" + line for line in lines), ""]


# --- Settings ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "setting, value, sent",
    [
        ("DETECT_EUROPEAN_ADDRESSES", False, "Lindenstra\u00dfe 12, 10115 Berlin and [POSTAL_ADDRESS_1]"),
        ("DETECT_POSTAL_ADDRESSES", False, "Lindenstra\u00dfe 12, 10115 Berlin and 742 Evergreen Terrace"),
        ("REDACTION_DISABLED_TYPES", "POSTAL_ADDRESS", "Lindenstra\u00dfe 12, 10115 Berlin and 742 Evergreen Terrace"),
    ],
)
def test_it_can_be_turned_off(setting, value, sent, httpx_mock, monkeypatch):
    monkeypatch.setattr(settings, setting, value)

    assert _sent_text("Lindenstra\u00dfe 12, 10115 Berlin and 742 Evergreen Terrace", httpx_mock) == sent


# --- Restoring the reply --------------------------------------------------------------------------------------

RESTORING_MODES = {
    "tags": ("STRUCTURAL_TAG", False),
    "synthetic": ("SYNTHETIC", True),
    "stateless crypto": ("STATELESS_CRYPTO", False),
}


def _echo(stream: bool):
    """A stub provider that echoes the text it received, as JSON or one character per event."""

    def callback(request: httpx.Request) -> httpx.Response:
        received = json.loads(request.content)["messages"][0]["content"]
        if not stream:
            return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role": "assistant", "content": received}}]})
        events = "".join(
            "data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": piece}}]}) + "\n\n" for piece in received
        )
        return httpx.Response(200, content=(events + "data: [DONE]\n\n").encode(), headers={"content-type": "text/event-stream"})

    return callback


def _reply(response, stream: bool) -> str:
    if not stream:
        return response.json()["choices"][0]["message"]["content"]
    return "".join(
        (choice.get("delta") or {}).get("content") or ""
        for line in response.text.splitlines()
        if line.startswith("data: {")
        for choice in json.loads(line[6:]).get("choices", [])
    )


@pytest.mark.parametrize("stream", [False, True], ids=["json", "stream, one character per event"])
@pytest.mark.parametrize("mode", sorted(RESTORING_MODES))
@pytest.mark.parametrize("country", sorted(ADDRESSES))
def test_every_address_is_restored_in_every_restoring_mode(country, mode, stream, httpx_mock, monkeypatch):
    header, synthetic = RESTORING_MODES[mode]
    monkeypatch.setattr(settings, "ENABLE_SYNTHETIC_SWAPPING", synthetic)
    httpx_mock.add_callback(_echo(stream), method="POST", url=OPENAI_CHAT)
    text = "\n\n".join(text for text, _address in ADDRESSES[country])

    response = client.post(
        "/v1/chat/completions",
        headers={**BYOK, "X-Session-ID": f"eu-address-{country}-{mode}-{stream}", "X-Shield-Masking-Mode": header},
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": text}], "stream": stream},
    )

    assert response.status_code == 200, response.text
    sent = json.loads(httpx_mock.get_requests()[-1].content)["messages"][0]["content"]
    for _text, address in ADDRESSES[country]:
        assert address not in sent, (address, sent)
    # The proxy writes "3\u00ba" as "3o" in every text it scans.
    assert _reply(response, stream) == text.replace("\u00ba", "o"), sent


@pytest.mark.parametrize("country, address", [(country, address) for country, _text, address in ROWS])
def test_a_synthetic_stand_in_is_another_address_of_the_same_form(country, address):
    for seed in range(20):
        made = european_addresses.stand_in(address, seed)

        assert made is not None and made.isascii(), made
        assert _found(made) == [made]
        assert made.count("\n") == address.count("\n")
        # No word and no number of the address is in it, but what every street has ("rue des").
        old, new = (
            {word.strip(".,").casefold() for word in value.split() if any(map(str.isdigit, word)) or word[:1].isupper()}
            for value in (address, made)
        )
        assert not (old & new) - {"via", "calle"}, (address, made)


@pytest.mark.parametrize(
    "line, country",
    [
        ("10115 Berlin", "de"), ("D-80331 M\u00fcnchen", "de"), ("75012 PARIS", "fr"), ("33000 Bordeaux Cedex", "fr"), ("94200 Ivry-sur-Seine", "fr"),
        ("28012 Madrid", "es"), ("50121 Firenze FI", "it"), ("3511ED Utrecht", "nl"), ("2514 EA 's-Gravenhage", "nl"), ("31-124 Krak\u00f3w", "pl"),
    ],
)
def test_a_line_with_only_a_town_gets_another_town_of_the_country(line, country):
    for seed in range(20):
        made = european_addresses.stand_in(line, seed)

        code, town = made.rsplit(" ", 1)
        assert town in european_addresses._TOWNS[country].split() and town.casefold() not in line.casefold()
        digits = line.removeprefix("D-")[: len(code)]
        assert [one.isdigit() for one in code] == [one.isdigit() for one in digits]


@pytest.mark.parametrize("address", ["742 Evergreen Terrace", "12 Oak Street\nSpringfield, IL 62704", "PO Box 1234, Austin, TX", "P.O. Box 77"])
def test_a_us_address_keeps_its_own_stand_in(address):
    assert european_addresses.stand_in(address, 7) is None


@pytest.mark.parametrize("line", ["Springfield, IL 62704", "New York NY 10001", "Austin, TX", "St. Paul, MN 55101-1234"])
def test_a_line_with_only_a_us_town_keeps_its_form(line):
    for seed in range(20):
        made = european_addresses.stand_in(line, seed)

        assert re.sub(r"\d", "9", re.sub(r"^[A-Za-z .]+?(?=,? [A-Z]{2}\b)", "", made))[-10:].count("9") == sum(map(str.isdigit, line))
        assert ("," in made) == ("," in line) and not set(re.findall(r"[\w.]+", line)) & set(re.findall(r"[\w.]+", made))


# --- Speed ----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "unit",
    [
        "Lindenstra\u00dfe 12, 10115 Berlin ", "stra\u00dfe 1 ", "de de de de Vriesstraat 1 ", "1 r. A ", "1 rue de la Paix de la Paix ",
        "via San San ", "calle a a a ", "ul. J. J. J. Kowalska ", "A 1 A 1 A 1 , 10115 Berlin ", "Adresse: Am Am Am Am ",
        "adresse;x\nAm Hang 2;x\n", "adresse,", "1", "A",
    ],
    ids=repr,
)
def test_a_megabyte_of_pieces_is_scanned_in_linear_time(unit):
    text = (unit * (1_000_000 // len(unit) + 1))[:1_000_000]

    started = time.perf_counter()
    pii_engine.detect_spans(text, metered=False)
    elapsed = time.perf_counter() - started

    assert elapsed < 10, elapsed

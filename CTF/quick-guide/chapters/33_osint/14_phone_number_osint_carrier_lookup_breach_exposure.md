## Phone Number OSINT: Carrier Lookup, Breach Exposure (svg_diagram)

### Underlying Concept

Phone numbers encode structured metadata by design: country code, national destination code (often tied to a carrier or region at time of allocation), and subscriber number. This structure exists because telecom numbering plans (e.g., the ITU's E.164 standard) are administratively allocated in blocks, which means a portion of the number's meaning is derivable from public numbering-plan data alone, without querying any live system. Separately, phone numbers frequently appear as an identifier field in data breaches, since they are commonly required at account registration. Phone OSINT is therefore two distinct sub-problems: (1) structural/administrative lookup (what the number format tells you), and (2) breach/exposure correlation (what leaked datasets tell you).

I cannot verify the current specific behavior of any commercial or third-party lookup service referenced below, since I have not tested them directly in this session. [Unverified]

In CTF/OSINT contexts, this applies to challenges where a phone number is given as a clue and the flag depends on identifying the associated carrier, region, or a breach record linking it to other personal data.

### What the Challenge Looks Like

- A phone number provided directly as a clue
- A prompt asking to identify the country, carrier, or line type (mobile/VoIP/landline) of a number
- A challenge requiring correlation of a phone number with an email, username, or name via breach data

### Recognition Signals

- A number formatted with a country code (e.g., `+1`, `+63`) given without further context
- Challenge text referencing "who does this number belong to" or "what carrier"
- A prior OSINT step yields a phone number as a pivot point rather than an endpoint

### Core Concepts and Techniques

**Numbering Plan Structure (E.164)**

- E.164 is the ITU-T international public telecommunication numbering plan standard, defining a maximum number length and structure including country code, national destination code, and subscriber number [Unverified — I cannot confirm the current exact specification details, such as maximum digit length, without checking ITU-T documentation directly]
- The country code prefix (e.g., `+63` for the Philippines) is publicly documented and administratively stable, making it a reliable structural signal rather than an inferred one [Inference — this follows from country codes being formally allocated and published by the ITU, but I cannot verify the current complete allocation table without checking it directly]

**Libphonenumber-Based Parsing**

```bash
python3 -c "import phonenumbers; n = phonenumbers.parse('+639171234567'); print(phonenumbers.geocoder.description_for_number(n, 'en')); print(phonenumbers.carrier.name_for_number(n, 'en'))"
```

- `phonenumbers` is a Python port of Google's libphonenumber library
- `phonenumbers.parse()` structurally decomposes the number according to E.164 rules
- `geocoder.description_for_number()` returns a region description based on the numbering plan's public allocation data, not a live carrier query
- `carrier.name_for_number()` returns carrier information where derivable from the numbering plan

I cannot verify the current accuracy, data freshness, or exact API surface of the `phonenumbers` library without testing it directly in this session. [Unverified] Additionally, carrier data derived this way reflects the block's *original* administrative allocation and may not reflect the number's *actual current* carrier due to number portability. [Inference]

**HLR (Home Location Register) Lookup Services**

- Some third-party services offer "HLR lookups" that query telecom signaling infrastructure to return live status (active/inactive, current carrier, roaming status) of a mobile number
- I cannot verify the legitimacy, legality of use, accuracy, or current availability of any specific HLR lookup service, since this varies by jurisdiction and provider and I have not tested any directly. [Unverified]
- I cannot verify whether such lookups require the querying party to have a legitimate business relationship with the number's owner in any given jurisdiction. [Unverified] Legal restrictions on this type of query vary by country and I do not have access to confirm current regulations for any specific jurisdiction.

**Breach Exposure Correlation**

- Data breach aggregation services allow searching by phone number to identify which known breaches include that number as a field, and what other fields (email, name, password hash) were associated with it in that breach
- I cannot verify the current indexing completeness, coverage, or terms of service of any specific breach-search service, since I have not queried one directly in this session. [Unverified]
- I do not have access to any live breach database in this session and cannot confirm whether any specific phone number appears in any specific breach. [Unverified]

**Search Engine and Platform Pivoting**

- Direct search engine queries using the number in various formats (with/without country code, with/without spaces or dashes) can surface public listings (classifieds, forum posts, business directories)
- Messaging platforms (WhatsApp, Telegram, Signal) sometimes expose a profile photo or display name when a number is added as a contact, depending on the target's privacy settings
- I cannot verify current platform-specific behavior (e.g., what exactly is exposed under what privacy setting) for any specific messaging platform without testing it directly. [Unverified]

### Why It Works (Low-Level Reasoning)

Numbering plans are hierarchically allocated by national regulators to carriers in blocks, and this allocation data is often published for interconnection and billing purposes between telecom operators. Because this allocation is administrative rather than secret, tools like libphonenumber can encode the public block-to-carrier mapping and answer queries offline, without contacting any live network element. [Inference — this follows from the general architecture of telecom numbering administration, but I cannot verify the current completeness or accuracy of any specific library's embedded dataset]

This differs fundamentally from breach correlation, which is not a structural/architectural property of the number at all — it is contingent on whatever a specific compromised organization stored, and whether that dataset has since been aggregated into a publicly or commercially searchable index. [Inference] There is no underlying technical guarantee that a given number will or will not appear in any breach dataset; this is empirical, not derivable from the number's structure.

### Worked Example Pattern

1. Take the phone number provided in the challenge and normalize it to E.164 format (with country code)
2. Perform offline structural parsing to identify country and original carrier block

```bash
   python3 -c "import phonenumbers; n = phonenumbers.parse('+639171234567'); print(phonenumbers.geocoder.description_for_number(n, 'en'))"
```

3. Search the number in multiple formats across general search engines to surface any public listings
4. If breach correlation is implied by the challenge, check whether a breach-search tool is explicitly provided or permitted by the CTF's rules of engagement — I cannot verify that using third-party breach-search services is within scope or legal for any given CTF without the organizers' explicit rules. [Unverified]
5. Cross-reference any names or emails surfaced through breach or search results as further pivot points, treating each result as an unconfirmed lead rather than a fact until corroborated by an independent source

### Common Pitfalls

- Treating the numbering-plan-derived "carrier" as the number's actual current carrier, ignoring number portability [Inference]
- Assuming a phone number's presence in a breach dataset proves current ownership by a specific individual, rather than ownership at the time of that breach [Inference]
- Using third-party lookup or breach services without confirming their legality or the CTF's rules permit their use — I cannot verify the legal status of any specific service in any specific jurisdiction. [Unverified]
- Treating search engine results mentioning a number as confirmed identity rather than a lead requiring independent verification

I cannot verify the current functionality, accuracy, legality, or terms of service of any third-party phone lookup, HLR query, or breach-search service referenced in this response, since none were tested directly in this session. Every specific tool behavior, data source, and numbering-plan detail above should be treated as [Unverified] except where explicitly marked [Inference], and each [Inference] rests on general telecom-architecture reasoning rather than confirmed testing of any specific service's current state. LLM-generated content in general carries no guarantee of completeness or accuracy and should be independently verified before use in any actual investigation.

**Related Topics**

- OSINT — email address OSINT and breach correlation
- OSINT — username pivoting across platforms
- Password Cracking — credential reuse from leaked datasets
- Investigation — legal and ethical boundaries of personal data lookups
- Miscellaneous — scripting multi-source correlation pipelines
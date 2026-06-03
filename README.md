# TOPSSIM 5G-AKA Roaming Authentication Dependency Graph

This repository contains a Mermaid dependency graph for the 5G-AKA roaming authentication flow.
```mermaid

flowchart LR

%% =========================
%% Color legend
%% =========================
subgraph LEGEND["Color coding"]
    L1["Super private<br/>Only USIM and HPLMN ARPF/HSM<br/>K, OP/OPc"]
    L2["UE/HPLMN private key material<br/>Not exposed to VPLMN<br/>XRES*, KAUSF"]
    L3["Visible or sent values<br/>Seen by UE or VPLMN<br/>RAND, AUTN, HXRES*, ABBA, ngKSI, SNN"]
    L4["UE generated values<br/>Computed on UE side<br/>RES, RES*"]
    L5["Shared after successful authentication<br/>UE, SEAF, and AMF side<br/>KSEAF, KAMF, NAS keys"]
    L6["Failure or resynchronization path<br/>AUTS, MAC-S, SQN resync"]
    L7["Computation or comparison step<br/>KDF, hash, compare, check"]
    L8["Subscriber identity<br/>SUPI known locally by UE and HPLMN"]
end

%% =========================
%% UE / USIM / ME
%% =========================
subgraph UE["UE / USIM / ME"]
    UE_K["K inside USIM<br/>never leaves USIM"]
    UE_OPC["OP/OPc inside USIM<br/>if Milenage is used"]
    UE_SUPI["SUPI<br/>known locally by UE/USIM"]
    UE_SNN["Serving Network Name<br/>constructed by UE from serving PLMN"]

    UE_RECV["Receive NAS Authentication Request<br/>RAND, AUTN, ngKSI, ABBA"]
    UE_SPLIT["Split AUTN<br/>(SQN xor AK), AMF, MAC-A"]

    UE_AK["AK = f5(K, RAND)"]
    UE_RECOVER_SQN["Recover SQN<br/>SQN = (SQN xor AK) xor AK"]

    UE_XMAC["Recalculate XMAC-A<br/>XMAC-A = f1(K, SQN, RAND, AMF)"]
    UE_COMPARE_MAC["Compare XMAC-A with MAC-A"]
    UE_CHECK_AMF_SEP["Check 5G AMF separation bit<br/>must be set to 1"]
    UE_CHECK_SQN["Check SQN freshness"]

    UE_RES["RES = f2(K, RAND)"]
    UE_CK["CK = f3(K, RAND)"]
    UE_IK["IK = f4(K, RAND)"]

    UE_RESSTAR["RES* = KDF(CK concat IK, SNN, RAND, RES)"]
    UE_KAUSF["KAUSF = KDF(CK concat IK, SNN, SQN xor AK)"]
    UE_KSEAF["KSEAF = KDF(KAUSF, SNN)"]
    UE_KAMF["KAMF = KDF(KSEAF, SUPI, ABBA)"]
    UE_NAS_KEYS["Derive NAS keys<br/>KNASint and KNASenc"]

    UE_SEND_RESSTAR["Send NAS Authentication Response<br/>RES*"]

    UE_MAC_FAIL["MAC failure<br/>Reject authentication"]
    UE_AMF_SEP_FAIL["AMF separation bit invalid<br/>Reject authentication"]

    UE_SQN_BAD["SQN too old<br/>or outside acceptable range"]
    UE_SQNMS["SQNMS<br/>USIM-side sequence number"]
    UE_AMFSTAR["AMF* = 0x0000<br/>dummy AMF for resync"]
    UE_AKSTAR["AK* = f5*(K, RAND)"]
    UE_CONC["Conc(SQNMS) = SQNMS xor AK*"]
    UE_MACS["MAC-S = f1*(K, SQNMS, RAND, AMF*)"]
    UE_AUTS["AUTS = Conc(SQNMS) concat MAC-S"]
    UE_SYNC_FAIL["Authentication Failure<br/>cause = synchronization failure<br/>include AUTS"]
end

%% =========================
%% VPLMN / SEAF / AMF
%% =========================
subgraph VPLMN["VPLMN / Visited Network / SEAF-AMF"]
    V_RECEIVE_SEAV["SEAF receives 5G SE AV from AUSF<br/>RAND, AUTN, HXRES*"]
    V_STORE["SEAF stores<br/>RAND, AUTN, HXRES*"]

    V_ABBA["Select or include ABBA<br/>anti-bidding parameter"]
    V_NGKSI["Assign ngKSI<br/>NAS key set identifier"]

    V_AUTH_REQ["AMF sends NAS Authentication Request<br/>RAND, AUTN, ngKSI, ABBA"]

    V_RECV_RESSTAR["SEAF receives RES* from UE"]
    V_HRESSTAR["HRES* = SHA256(RAND concat RES*)<br/>least significant 128 bits"]
    V_COMPARE_HRES["Compare HRES* with HXRES*"]

    V_HRES_FAIL["If HRES* does not match HXRES*<br/>authentication fails at SEAF"]
    V_SEND_CONFIRM["If match, SEAF sends RES* to AUSF<br/>authentication confirmation"]

    V_RECV_KSEAF_SUPI["SEAF receives KSEAF and SUPI from AUSF<br/>only after RES* is verified"]
    V_KAMF["SEAF derives KAMF<br/>KAMF = KDF(KSEAF, SUPI, ABBA)"]
    V_SEND_KAMF_AMF["SEAF provides KAMF and ngKSI<br/>to AMF"]
    V_NAS_KEYS["AMF derives NAS keys<br/>KNASint and KNASenc"]
    V_NAS_SMC["AMF sends NAS Security Mode Command<br/>uses NAS integrity and ciphering keys"]

    V_FORWARD_SYNC["Forward synchronization failure<br/>RAND and AUTS toward AUSF"]
end

%% =========================
%% HPLMN / AUSF / UDM / ARPF
%% =========================
subgraph HPLMN["HPLMN / Home Network / AUSF-UDM-ARPF"]
    H_SUPI["SUPI / IMSI<br/>subscriber identity in HPLMN"]
    H_K["K<br/>protected in ARPF/HSM"]
    H_OPC["OP/OPc<br/>operator variant value if Milenage is used"]
    H_SQN["SQN<br/>HPLMN sequence number"]
    H_AMF["AMF field<br/>16-bit authentication management field"]
    H_AMF_SEP["5G AMF separation bit<br/>set to 1"]
    H_SNN["Serving Network Name<br/>constructed by HPLMN/AUSF<br/>used as KDF input"]

    H_RAND["Generate RAND"]

    H_AKA["ARPF runs AKA functions<br/>f1 to f5"]
    H_MACA["MAC-A = f1(K, SQN, RAND, AMF)"]
    H_XRES["XRES = f2(K, RAND)"]
    H_CK["CK = f3(K, RAND)"]
    H_IK["IK = f4(K, RAND)"]
    H_AK["AK = f5(K, RAND)"]

    H_AUTN["AUTN = (SQN xor AK) concat AMF concat MAC-A"]

    H_XRESSTAR["XRES* = KDF(CK concat IK, SNN, RAND, XRES)"]
    H_KAUSF["KAUSF = KDF(CK concat IK, SNN, SQN xor AK)"]

    H_HEAV["UDM/ARPF creates 5G HE AV<br/>RAND, AUTN, XRES*, KAUSF"]

    H_AUSF_STORE["AUSF temporarily stores<br/>XRES* and authentication context"]
    H_DERIVE_KSEAF["AUSF derives KSEAF<br/>KSEAF = KDF(KAUSF, SNN)"]
    H_HXRESSTAR["AUSF computes HXRES*<br/>SHA256(RAND concat XRES*)<br/>least significant 128 bits"]

    H_SEAV["AUSF sends 5G SE AV to SEAF<br/>RAND, AUTN, HXRES*<br/>KSEAF is not sent yet"]

    H_WAIT_RES["AUSF receives RES*<br/>inside SEAF confirmation"]
    H_COMPARE_XRES["AUSF compares RES* with XRES*"]
    H_XRES_FAIL["If RES* does not match XRES*<br/>authentication fails at AUSF"]

    H_SEND_KSEAF_SUPI["If match, AUSF sends<br/>KSEAF and SUPI to SEAF"]

    H_RESYNC_RECV["AUSF receives synchronization failure<br/>RAND and AUTS"]
    H_FORWARD_RESYNC["AUSF forwards resync request<br/>to UDM/ARPF"]
    H_RAND_RECV["RAND received from SEAF<br/>from synchronization failure"]

    H_AMFSTAR["AMF* = 0x0000<br/>dummy AMF for resync"]
    H_AKSTAR["ARPF recomputes AK*<br/>AK* = f5*(K, RAND received)"]
    H_RECOVER_SQNMS["Recover SQNMS<br/>SQNMS = Conc(SQNMS) xor AK*"]
    H_XMACS["Recompute XMAC-S<br/>XMAC-S = f1*(K, SQNMS, RAND received, AMF*)"]
    H_COMPARE_MACS["Compare XMAC-S with MAC-S"]
    H_UPDATE_SQN["If valid, update or resync HPLMN SQN"]
    H_NEW_HEAV["Generate fresh 5G HE AV<br/>RANDnew, AUTNnew, XRES*new, KAUSFnew"]
    H_RESYNC_STORE["Store fresh authentication context<br/>after successful resynchronization"]
    H_RESYNC_REJECT["If MAC-S invalid<br/>reject resynchronization"]
end

%% =========================
%% Same-value correspondence, not protocol transfer
%% =========================
%% Replace these two broken lines:
%% UE_SNN -.same constructed SNN value. not sent by HPLMN to UE.-> H_SNN
%% UE_SUPI -.same subscriber identity. UE already knows it locally.-> H_SUPI

%% With these valid Mermaid lines:
UE_SNN -.-> H_SNN
UE_SUPI -.-> H_SUPI
%% =========================
%% HPLMN creates 5G HE AV
%% =========================
H_K --> H_AKA
H_OPC --> H_AKA
H_SQN --> H_AKA
H_AMF_SEP --> H_AMF
H_AMF --> H_AKA
H_RAND --> H_AKA

H_AKA --> H_MACA
H_AKA --> H_XRES
H_AKA --> H_CK
H_AKA --> H_IK
H_AKA --> H_AK

H_SQN --> H_AUTN
H_AK --> H_AUTN
H_AMF --> H_AUTN
H_MACA --> H_AUTN

H_CK --> H_XRESSTAR
H_IK --> H_XRESSTAR
H_SNN --> H_XRESSTAR
H_RAND --> H_XRESSTAR
H_XRES --> H_XRESSTAR

H_CK --> H_KAUSF
H_IK --> H_KAUSF
H_SNN --> H_KAUSF
H_AK --> H_KAUSF
H_SQN --> H_KAUSF

H_RAND --> H_HEAV
H_AUTN --> H_HEAV
H_XRESSTAR --> H_HEAV
H_KAUSF --> H_HEAV

%% =========================
%% AUSF creates 5G SE AV
%% =========================
H_HEAV --> H_AUSF_STORE
H_XRESSTAR --> H_AUSF_STORE

H_KAUSF --> H_DERIVE_KSEAF
H_SNN --> H_DERIVE_KSEAF

H_RAND --> H_HXRESSTAR
H_XRESSTAR --> H_HXRESSTAR

H_RAND --> H_SEAV
H_AUTN --> H_SEAV
H_HXRESSTAR --> H_SEAV

%% =========================
%% VPLMN sends challenge to UE
%% =========================
H_SEAV --> V_RECEIVE_SEAV
V_RECEIVE_SEAV --> V_STORE
V_STORE --> V_AUTH_REQ
V_ABBA --> V_AUTH_REQ
V_NGKSI --> V_AUTH_REQ
V_AUTH_REQ --> UE_RECV

%% =========================
%% UE verifies AUTN
%% =========================
UE_RECV --> UE_SPLIT

UE_K --> UE_AK
UE_OPC --> UE_AK
UE_RECV --> UE_AK

UE_SPLIT --> UE_RECOVER_SQN
UE_AK --> UE_RECOVER_SQN

UE_RECOVER_SQN --> UE_XMAC
UE_SPLIT --> UE_XMAC
UE_K --> UE_XMAC
UE_OPC --> UE_XMAC
UE_RECV --> UE_XMAC

UE_XMAC --> UE_COMPARE_MAC
UE_SPLIT --> UE_COMPARE_MAC

UE_COMPARE_MAC -->|MAC valid| UE_CHECK_AMF_SEP
UE_COMPARE_MAC -->|MAC invalid| UE_MAC_FAIL

UE_CHECK_AMF_SEP -->|separation bit valid| UE_CHECK_SQN
UE_CHECK_AMF_SEP -->|separation bit invalid| UE_AMF_SEP_FAIL

%% =========================
%% Normal successful UE path
%% =========================
UE_CHECK_SQN -->|SQN fresh| UE_RES
UE_CHECK_SQN -->|SQN fresh| UE_CK
UE_CHECK_SQN -->|SQN fresh| UE_IK

UE_K --> UE_RES
UE_OPC --> UE_RES
UE_RECV --> UE_RES

UE_K --> UE_CK
UE_OPC --> UE_CK
UE_RECV --> UE_CK

UE_K --> UE_IK
UE_OPC --> UE_IK
UE_RECV --> UE_IK

UE_RES --> UE_RESSTAR
UE_CK --> UE_RESSTAR
UE_IK --> UE_RESSTAR
UE_RECV --> UE_RESSTAR
UE_SNN --> UE_RESSTAR

UE_CK --> UE_KAUSF
UE_IK --> UE_KAUSF
UE_SNN --> UE_KAUSF
UE_SPLIT --> UE_KAUSF

UE_KAUSF --> UE_KSEAF
UE_SNN --> UE_KSEAF

UE_KSEAF --> UE_KAMF
UE_SUPI --> UE_KAMF
UE_RECV --> UE_KAMF

UE_KAMF --> UE_NAS_KEYS
UE_RESSTAR --> UE_SEND_RESSTAR
UE_SEND_RESSTAR --> V_RECV_RESSTAR

%% =========================
%% SEAF local check and AUSF final check
%% =========================
V_RECV_RESSTAR --> V_HRESSTAR
V_STORE --> V_HRESSTAR

V_HRESSTAR --> V_COMPARE_HRES
V_STORE --> V_COMPARE_HRES

V_COMPARE_HRES -->|match| V_SEND_CONFIRM
V_COMPARE_HRES -->|no match| V_HRES_FAIL

V_SEND_CONFIRM --> H_WAIT_RES
H_WAIT_RES --> H_COMPARE_XRES
H_AUSF_STORE --> H_COMPARE_XRES

H_COMPARE_XRES -->|match| H_SEND_KSEAF_SUPI
H_COMPARE_XRES -->|no match| H_XRES_FAIL

H_DERIVE_KSEAF --> H_SEND_KSEAF_SUPI
H_SUPI --> H_SEND_KSEAF_SUPI
H_SEND_KSEAF_SUPI --> V_RECV_KSEAF_SUPI

V_RECV_KSEAF_SUPI --> V_KAMF
V_ABBA --> V_KAMF
V_KAMF --> V_SEND_KAMF_AMF
V_NGKSI --> V_SEND_KAMF_AMF
V_SEND_KAMF_AMF --> V_NAS_KEYS
V_NAS_KEYS --> V_NAS_SMC
UE_NAS_KEYS --> V_NAS_SMC

%% =========================
%% SQN resynchronization path
%% =========================
UE_CHECK_SQN -->|SQN not fresh| UE_SQN_BAD

UE_SQN_BAD --> UE_SQNMS
UE_SQN_BAD --> UE_AKSTAR

UE_K --> UE_AKSTAR
UE_OPC --> UE_AKSTAR
UE_RECV --> UE_AKSTAR

UE_SQNMS --> UE_CONC
UE_AKSTAR --> UE_CONC

UE_SQNMS --> UE_MACS
UE_RECV --> UE_MACS
UE_AMFSTAR --> UE_MACS
UE_K --> UE_MACS
UE_OPC --> UE_MACS

UE_CONC --> UE_AUTS
UE_MACS --> UE_AUTS
UE_AUTS --> UE_SYNC_FAIL

UE_SYNC_FAIL --> V_FORWARD_SYNC
V_FORWARD_SYNC --> H_RESYNC_RECV
H_RESYNC_RECV --> H_FORWARD_RESYNC
H_RESYNC_RECV --> H_RAND_RECV

H_FORWARD_RESYNC --> H_AKSTAR
H_K --> H_AKSTAR
H_OPC --> H_AKSTAR
H_RAND_RECV --> H_AKSTAR

H_AKSTAR --> H_RECOVER_SQNMS
UE_AUTS --> H_RECOVER_SQNMS

H_RECOVER_SQNMS --> H_XMACS
H_RAND_RECV --> H_XMACS
H_AMFSTAR --> H_XMACS
H_K --> H_XMACS
H_OPC --> H_XMACS

H_XMACS --> H_COMPARE_MACS
UE_AUTS --> H_COMPARE_MACS

H_COMPARE_MACS -->|valid| H_UPDATE_SQN
H_COMPARE_MACS -->|invalid| H_RESYNC_REJECT

H_UPDATE_SQN --> H_NEW_HEAV
H_NEW_HEAV --> H_RESYNC_STORE
H_RESYNC_STORE --> H_AUSF_STORE

%% =========================
%% Styles
%% =========================
classDef secret fill:#f8cecc,stroke:#b85450,color:#000;
classDef privateKeyMaterial fill:#fff2cc,stroke:#d6b656,color:#000;
classDef visible fill:#dae8fc,stroke:#6c8ebf,color:#000;
classDef ueGenerated fill:#e1d5e7,stroke:#9673a6,color:#000;
classDef shared fill:#d5e8d4,stroke:#82b366,color:#000;
classDef resync fill:#f4cccc,stroke:#cc0000,color:#000;
classDef calc fill:#f5f5f5,stroke:#666666,color:#000;
classDef identity fill:#eadcf8,stroke:#8e44ad,color:#000;

class L1,UE_K,UE_OPC,H_K,H_OPC secret;

class L2,H_SQN,H_AMF,H_AMF_SEP,H_XRES,H_CK,H_IK,H_AK,H_XRESSTAR,H_KAUSF,H_HEAV,H_AUSF_STORE privateKeyMaterial;

class L3,UE_SNN,H_SNN,H_RAND,H_MACA,H_AUTN,H_HXRESSTAR,H_SEAV,V_RECEIVE_SEAV,V_STORE,V_ABBA,V_NGKSI,V_AUTH_REQ,UE_RECV visible;

class L4,UE_AK,UE_RECOVER_SQN,UE_XMAC,UE_RES,UE_CK,UE_IK,UE_RESSTAR,UE_KAUSF,UE_SEND_RESSTAR,V_RECV_RESSTAR ueGenerated;

class L5,UE_KSEAF,UE_KAMF,UE_NAS_KEYS,H_DERIVE_KSEAF,H_SEND_KSEAF_SUPI,V_RECV_KSEAF_SUPI,V_KAMF,V_SEND_KAMF_AMF,V_NAS_KEYS,V_NAS_SMC shared;

class L6,UE_SQN_BAD,UE_SQNMS,UE_AMFSTAR,UE_AKSTAR,UE_CONC,UE_MACS,UE_AUTS,UE_SYNC_FAIL,V_FORWARD_SYNC,H_RESYNC_RECV,H_FORWARD_RESYNC,H_RAND_RECV,H_AMFSTAR,H_AKSTAR,H_RECOVER_SQNMS,H_XMACS,H_UPDATE_SQN,H_NEW_HEAV,H_RESYNC_STORE,H_RESYNC_REJECT,UE_MAC_FAIL,UE_AMF_SEP_FAIL,V_HRES_FAIL,H_XRES_FAIL resync;

class L7,H_AKA,UE_SPLIT,UE_COMPARE_MAC,UE_CHECK_AMF_SEP,UE_CHECK_SQN,V_HRESSTAR,V_COMPARE_HRES,V_SEND_CONFIRM,H_WAIT_RES,H_COMPARE_XRES,H_COMPARE_MACS calc;

class L8,UE_SUPI,H_SUPI identity;

```

import React, { useState, useEffect, useRef, useCallback } from 'react';
import { initializeApp } from 'firebase/app';
import {
  getAuth,
  signInAnonymously,
  signInWithCustomToken,
  onAuthStateChanged
} from 'firebase/auth';
import {
  getFirestore,
  collection,
  doc,
  setDoc,
  addDoc,
  deleteDoc,
  getDocs,
  onSnapshot
} from 'firebase/firestore';
import {
  Shield,
  ShieldCheck,
  ShieldAlert,
  Lock,
  Unlock,
  Key,
  Copy,
  Check,
  Send,
  RefreshCw,
  Columns,
  Eye,
  EyeOff,
  FlaskConical,
  LogOut,
  Users,
  ArrowRight,
  AlertCircle,
  X,
  Terminal,
  Sparkles,
  Flame,
  Clock,
  Fingerprint
} from 'lucide-react';

// --- INIZIALIZZAZIONE FIREBASE (OBBLIGATORIA FUORI DAL COMPONENTE) ---
const firebaseConfig = JSON.parse(__firebase_config);
const app = initializeApp(firebaseConfig);
const auth = getAuth(app);
const db = getFirestore(app);
const appId = typeof __app_id !== 'undefined' ? __app_id : 'default-app-id';

// --- UTILITY CRITTOGRAFICHE REALI (WEB CRYPTO API: AES-256-GCM + PBKDF2) ---
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToArrayBuffer(base64) {
  const binary = atob(base64.trim());
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function generateRoomCode() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const arr = new Uint8Array(12);
  window.crypto.getRandomValues(arr);
  let part1 = '';
  let part2 = '';
  let part3 = '';
  for (let i = 0; i < 4; i++) {
    part1 += chars[arr[i] % chars.length];
    part2 += chars[arr[i + 4] % chars.length];
    part3 += chars[arr[i + 8] % chars.length];
  }
  return `${part1}-${part2}-${part3}`;
}

function generateSessionKey() {
  const bytes = new Uint8Array(32); // 256 bit di entropia
  window.crypto.getRandomValues(bytes);
  return arrayBufferToBase64(bytes.buffer)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

const FINGERPRINT_SYMBOLS = ['◈', '◉', '⬡', '⬢', '◇', '◆', '▲', '▼', '★', '✦', '⚡', '◎', '⬢', '⟐', '⟠', '⬟'];

async function deriveSessionFingerprint(keyString) {
  if (!keyString || !keyString.trim()) return null;
  const hashBuffer = await window.crypto.subtle.digest('SHA-256', encoder.encode(keyString.trim()));
  const bytes = new Uint8Array(hashBuffer);
  const hex = Array.from(bytes.slice(0, 4))
    .map((b) => b.toString(16).toUpperCase().padStart(2, '0'))
    .join('');
  const symbols = Array.from(bytes.slice(4, 8))
    .map((b) => FINGERPRINT_SYMBOLS[b % FINGERPRINT_SYMBOLS.length])
    .join(' ');
  return { hex, symbols };
}

function formatCountdown(msRemaining) {
  if (msRemaining <= 0) return '00:00';
  const totalSeconds = Math.floor(msRemaining / 1000);
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  if (hours > 0) {
    return `${String(hours).padStart(2, '0')}:${String(minutes).padStart(2, '0')}:${String(seconds).padStart(2, '0')}`;
  }
  return `${String(minutes).padStart(2, '0')}:${String(seconds).padStart(2, '0')}`;
}

async function deriveAESKey(password, saltBytes) {
  const keyMaterial = await window.crypto.subtle.importKey(
    'raw',
    encoder.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  return window.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: 100000,
      hash: 'SHA-256'
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Cifra un testo in chiaro con AES-256-GCM e PBKDF2.
 * Ritorna una stringa Base64 contenente: [16 byte Salt] + [12 byte IV] + [Ciphertext + AuthTag].
 */
async function encryptMessage(plaintext, password) {
  const salt = window.crypto.getRandomValues(new Uint8Array(16));
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAESKey(password, salt);

  const encryptedBuffer = await window.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    encoder.encode(plaintext)
  );

  const cipherBytes = new Uint8Array(encryptedBuffer);
  const combined = new Uint8Array(salt.length + iv.length + cipherBytes.length);
  combined.set(salt, 0);
  combined.set(iv, salt.length);
  combined.set(cipherBytes, salt.length + iv.length);

  return arrayBufferToBase64(combined.buffer);
}

/**
 * Decifra un payload Base64 prodotto da encryptMessage usando AES-256-GCM.
 */
async function decryptMessage(payloadBase64, password) {
  const combined = new Uint8Array(base64ToArrayBuffer(payloadBase64));
  if (combined.length < 29) {
    throw new Error('Payload cifrato non valido o incompleto.');
  }
  const salt = combined.slice(0, 16);
  const iv = combined.slice(16, 28);
  const ciphertext = combined.slice(28);

  const key = await deriveAESKey(password, salt);

  const decryptedBuffer = await window.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    key,
    ciphertext
  );

  return decoder.decode(decryptedBuffer);
}

// --- COMPONENTE PRINCIPALE ---
export default function App() {
  // Auth & Firebase State
  const [user, setUser] = useState(null);
  const [authReady, setAuthReady] = useState(false);

  // Navigation / Room State
  const [screen, setScreen] = useState('lobby'); // 'lobby' | 'chat'
  const [lobbyTab, setLobbyTab] = useState('create'); // 'create' | 'join'
  const [roomCode, setRoomCode] = useState('');
  const [sessionKey, setSessionKey] = useState('');
  const [showKeyLobby, setShowKeyLobby] = useState(false);
  const [showJoinKey, setShowJoinKey] = useState(false);
  const [joinRoomInput, setJoinRoomInput] = useState('');
  const [joinKeyInput, setJoinKeyInput] = useState('');
  const [errorBanner, setErrorBanner] = useState('');

  // Room TTL & Security State
  const [selectedTtlMinutes, setSelectedTtlMinutes] = useState(60); // 15 | 60 | 1440
  const [roomExpiresAt, setRoomExpiresAt] = useState(null);
  const [remainingMs, setRemainingMs] = useState(null);
  const [fingerprint, setFingerprint] = useState(null);
  const [isDestroying, setIsDestroying] = useState(false);
  const [showDestroyConfirm, setShowDestroyConfirm] = useState(false);

  // Chat State
  const [messages, setMessages] = useState([]);
  const [participantsCount, setParticipantsCount] = useState(1);
  const [inputText, setInputText] = useState('');
  const [livePreview, setLivePreview] = useState('');
  const [isSending, setIsSending] = useState(false);

  // Display / Decryption Modes
  const [sideBySide, setSideBySide] = useState(true);
  const [autoDecrypt, setAutoDecrypt] = useState(true);
  const [decryptedMap, setDecryptedMap] = useState({}); // { [msgId]: string }
  const [manualDecryptedMap, setManualDecryptedMap] = useState({}); // { [msgId]: string }

  // Manual Decrypt Modal
  const [manualModalMsg, setManualModalMsg] = useState(null);
  const [manualKeyAttempt, setManualKeyAttempt] = useState('');
  const [manualModalError, setManualModalError] = useState('');

  // Crypto Lab Drawer
  const [labOpen, setLabOpen] = useState(false);
  const [labMode, setLabMode] = useState('encrypt'); // 'encrypt' | 'decrypt'
  const [labInput, setLabInput] = useState('');
  const [labKey, setLabKey] = useState('');
  const [labOutput, setLabOutput] = useState('');
  const [labError, setLabError] = useState('');

  // Clipboard Feedback
  const [copiedId, setCopiedId] = useState(null);

  const messagesEndRef = useRef(null);

  // 1. AUTENTICAZIONE FIREBASE (REGOLA 3: Auth prima delle query)
  useEffect(() => {
    const initAuth = async () => {
      try {
        if (typeof __initial_auth_token !== 'undefined' && __initial_auth_token) {
          await signInWithCustomToken(auth, __initial_auth_token);
        } else {
          await signInAnonymously(auth);
        }
      } catch (err) {
        console.error('Errore autenticazione:', err);
      }
    };
    initAuth();

    const unsubscribe = onAuthStateChanged(auth, (currentUser) => {
      setUser(currentUser);
      setAuthReady(true);
    });
    return () => unsubscribe();
  }, []);

  // Pre-popola un codice stanza e una chiave quando si entra nella lobby
  useEffect(() => {
    if (!roomCode && screen === 'lobby') {
      setRoomCode(generateRoomCode());
      setSessionKey(generateSessionKey());
    }
  }, [roomCode, screen]);

  // Calcola l'impronta SHA-256 della chiave di sessione (solo in memoria)
  useEffect(() => {
    let cancelled = false;
    const compute = async () => {
      if (!sessionKey.trim()) {
        setFingerprint(null);
        return;
      }
      try {
        const fp = await deriveSessionFingerprint(sessionKey);
        if (!cancelled) setFingerprint(fp);
      } catch {
        if (!cancelled) setFingerprint(null);
      }
    };
    compute();
    return () => {
      cancelled = true;
    };
  }, [sessionKey]);

  // Countdown TTL della stanza
  useEffect(() => {
    if (screen !== 'chat' || !roomExpiresAt) {
      setRemainingMs(null);
      return;
    }
    const tick = () => {
      const diff = roomExpiresAt - Date.now();
      if (diff <= 0) {
        setRemainingMs(0);
        handleSelfDestructRoom(true);
      } else {
        setRemainingMs(diff);
      }
    };
    tick();
    const interval = setInterval(tick, 1000);
    return () => clearInterval(interval);
  }, [screen, roomExpiresAt]);

  // 2. LISTENER MESSAGGI E PARTECIPANTI IN TEMPO REALE (REGOLA 1 & 2)
  useEffect(() => {
    if (!user || screen !== 'chat' || !roomCode) return;

    const normalizedRoom = roomCode.trim().toUpperCase();
    const metaDocRef = doc(
      db,
      'artifacts',
      appId,
      'public',
      'data',
      'cipherlink_rooms',
      normalizedRoom
    );

    const unsubMeta = onSnapshot(
      metaDocRef,
      (snap) => {
        if (!snap.exists()) return;
        const data = snap.data();
        if (data.destroyed) {
          setMessages([]);
          setDecryptedMap({});
          setManualDecryptedMap({});
          setInputText('');
          setLivePreview('');
          setRoomExpiresAt(null);
          setScreen('lobby');
          setLobbyTab('create');
          setRoomCode(generateRoomCode());
          setSessionKey(generateSessionKey());
          setErrorBanner('La stanza è stata autodistrutta o è scaduta.');
          return;
        }
        if (data.expiresAt) {
          setRoomExpiresAt(data.expiresAt);
        }
      },
      (err) => {
        console.error('Errore lettura metadati stanza:', err);
      }
    );

    const messagesRef = collection(
      db,
      'artifacts',
      appId,
      'public',
      'data',
      `cipherlink_msg_${normalizedRoom}`
    );

    const unsubMessages = onSnapshot(
      messagesRef,
      (snapshot) => {
        const fetched = snapshot.docs.map((d) => ({
          id: d.id,
          ...d.data()
        }));
        // Ordinamento lato client (no orderBy su Firestore per Regola 2)
        fetched.sort((a, b) => (a.timestamp || 0) - (b.timestamp || 0));
        setMessages(fetched);
      },
      (err) => {
        console.error('Errore lettura messaggi:', err);
        setErrorBanner('Errore di sincronizzazione con la stanza.');
      }
    );

    const peersRef = collection(
      db,
      'artifacts',
      appId,
      'public',
      'data',
      `cipherlink_peers_${normalizedRoom}`
    );

    const unsubPeers = onSnapshot(
      peersRef,
      (snapshot) => {
        setParticipantsCount(snapshot.docs.length || 1);
      },
      (err) => {
        console.error('Errore lettura partecipanti:', err);
      }
    );

    return () => {
      unsubMeta();
      unsubMessages();
      unsubPeers();
    };
  }, [user, screen, roomCode]);

  // 3. DECIFRAZIONE AUTOMATICA DEI MESSAGGI QUANDO ATTIVA
  useEffect(() => {
    if (!autoDecrypt || !sessionKey || messages.length === 0) {
      return;
    }

    let cancelled = false;
    const runDecrypt = async () => {
      const nextMap = {};
      for (const msg of messages) {
        if (!msg.ciphertext) continue;
        try {
          const text = await decryptMessage(msg.ciphertext, sessionKey);
          nextMap[msg.id] = text;
        } catch {
          nextMap[msg.id] = null; // Chiave errata per questo messaggio
        }
      }
      if (!cancelled) {
        setDecryptedMap(nextMap);
      }
    };
    runDecrypt();
    return () => {
      cancelled = true;
    };
  }, [messages, sessionKey, autoDecrypt]);

  // 4. ANTEPRIMA LIVE DEL TESTO CIFRATO MENTRE L'UTENTE SCRIVE
  useEffect(() => {
    if (!inputText.trim() || !sessionKey || screen !== 'chat') {
      setLivePreview('');
      return;
    }

    const timer = setTimeout(async () => {
      try {
        const cipher = await encryptMessage(inputText, sessionKey);
        setLivePreview(cipher);
      } catch {
        setLivePreview('');
      }
    }, 180);

    return () => clearTimeout(timer);
  }, [inputText, sessionKey, screen]);

  // Scroll automatico all'ultimo messaggio
  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages.length, sideBySide]);

  // --- HELPER: COPIA NEGLI APPUNTI ---
  const copyToClipboard = useCallback(async (text, id) => {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  }, []);

  // --- AZIONI STANZA ---
  const registerPeer = async (targetRoom) => {
    if (!user) return;
    const peerDoc = doc(
      db,
      'artifacts',
      appId,
      'public',
      'data',
      `cipherlink_peers_${targetRoom}`,
      user.uid
    );
    await setDoc(peerDoc, {
      uid: user.uid,
      joinedAt: Date.now()
    });
  };

  const handleCreateRoom = async () => {
    if (!user) {
      setErrorBanner('Connessione sicura in corso, riprova tra un istante...');
      return;
    }
    setErrorBanner('');
    const normalized = roomCode.trim().toUpperCase();
    const expiresAt = Date.now() + selectedTtlMinutes * 60 * 1000;
    try {
      const metaDocRef = doc(
        db,
        'artifacts',
        appId,
        'public',
        'data',
        'cipherlink_rooms',
        normalized
      );
      await setDoc(metaDocRef, {
        createdAt: Date.now(),
        expiresAt,
        ttlMinutes: selectedTtlMinutes,
        destroyed: false
      });
      await registerPeer(normalized);
      setRoomExpiresAt(expiresAt);
      setDecryptedMap({});
      setManualDecryptedMap({});
      setMessages([]);
      setScreen('chat');
    } catch (err) {
      console.error(err);
      setErrorBanner('Impossibile creare la stanza. Riprova.');
    }
  };

  const handleJoinRoom = async (e) => {
    e.preventDefault();
    if (!user) {
      setErrorBanner('Connessione sicura in corso, riprova tra un istante...');
      return;
    }
    const cleanRoom = joinRoomInput.trim().toUpperCase();
    if (!cleanRoom) {
      setErrorBanner('Inserisci il codice stanza usa e getta.');
      return;
    }
    setErrorBanner('');
    try {
      await registerPeer(cleanRoom);
      setRoomCode(cleanRoom);
      const providedKey = joinKeyInput.trim();
      setSessionKey(providedKey);
      // Se l'utente non ha inserito la chiave, attiva automaticamente la modalità manuale
      setAutoDecrypt(Boolean(providedKey));
      setDecryptedMap({});
      setManualDecryptedMap({});
      setMessages([]);
      setScreen('chat');
    } catch (err) {
      console.error(err);
      setErrorBanner('Impossibile entrare nella stanza.');
    }
  };

  const handleSelfDestructRoom = async (isAutoExpired = false) => {
    if (!user || !roomCode || isDestroying) return;
    setIsDestroying(true);
    const normalized = roomCode.trim().toUpperCase();
    try {
      const messagesRef = collection(
        db,
        'artifacts',
        appId,
        'public',
        'data',
        `cipherlink_msg_${normalized}`
      );
      const msgSnap = await getDocs(messagesRef);
      await Promise.all(msgSnap.docs.map((d) => deleteDoc(d.ref)));

      const peersRef = collection(
        db,
        'artifacts',
        appId,
        'public',
        'data',
        `cipherlink_peers_${normalized}`
      );
      const peersSnap = await getDocs(peersRef);
      await Promise.all(peersSnap.docs.map((d) => deleteDoc(d.ref)));

      const metaDocRef = doc(
        db,
        'artifacts',
        appId,
        'public',
        'data',
        'cipherlink_rooms',
        normalized
      );
      await setDoc(metaDocRef, {
        destroyed: true,
        destroyedAt: Date.now()
      });
    } catch (err) {
      console.error('Errore autodistruzione stanza:', err);
    } finally {
      setIsDestroying(false);
      setShowDestroyConfirm(false);
      setRoomCode(generateRoomCode());
      setSessionKey(generateSessionKey());
      setJoinRoomInput('');
      setJoinKeyInput('');
      setMessages([]);
      setDecryptedMap({});
      setManualDecryptedMap({});
      setInputText('');
      setLivePreview('');
      setRoomExpiresAt(null);
      setAutoDecrypt(true);
      setScreen('lobby');
      setLobbyTab('create');
      setErrorBanner(
        isAutoExpired
          ? 'Tempo scaduto: la stanza è stata autodistrutta automaticamente.'
          : 'Stanza autodistrutta: tutti i messaggi e i dati della stanza sono stati eliminati.'
      );
    }
  };

  const handleRegenerateCommunication = () => {
    setRoomCode(generateRoomCode());
    setSessionKey(generateSessionKey());
    setJoinRoomInput('');
    setJoinKeyInput('');
    setMessages([]);
    setDecryptedMap({});
    setManualDecryptedMap({});
    setInputText('');
    setLivePreview('');
    setRoomExpiresAt(null);
    setAutoDecrypt(true);
    setScreen('lobby');
    setLobbyTab('create');
  };

  // --- INVIO MESSAGGIO CIFRATO ---
  const handleSendMessage = async (e) => {
    e.preventDefault();
    if (!inputText.trim() || !user || !roomCode) return;
    if (!sessionKey) {
      setErrorBanner('Imposta una chiave di sessione per cifrare e inviare messaggi.');
      return;
    }

    setIsSending(true);
    setErrorBanner('');
    try {
      const ciphertext = await encryptMessage(inputText, sessionKey);
      const normalized = roomCode.trim().toUpperCase();
      const messagesRef = collection(
        db,
        'artifacts',
        appId,
        'public',
        'data',
        `cipherlink_msg_${normalized}`
      );

      await addDoc(messagesRef, {
        senderId: user.uid,
        ciphertext, // SOLO il payload Base64 cifrato viene inviato al server!
        timestamp: Date.now(),
        algo: 'AES-256-GCM'
      });

      setInputText('');
      setLivePreview('');
    } catch (err) {
      console.error(err);
      setErrorBanner('Errore durante la cifratura o l’invio del messaggio.');
    } finally {
      setIsSending(false);
    }
  };

  // --- DECIFRAZIONE MANUALE DEL SINGOLO MESSAGGIO ---
  const handleManualDecryptSubmit = async (e) => {
    e.preventDefault();
    if (!manualModalMsg || !manualKeyAttempt.trim()) return;
    setManualModalError('');
    try {
      const plain = await decryptMessage(manualModalMsg.ciphertext, manualKeyAttempt.trim());
      setManualDecryptedMap((prev) => ({
        ...prev,
        [manualModalMsg.id]: plain
      }));
      setManualModalMsg(null);
      setManualKeyAttempt('');
    } catch {
      setManualModalError('Chiave errata o messaggio corrotto.');
    }
  };

  // --- LABORATORIO CRITTOGRAFICO ---
  const handleLabAction = async (e) => {
    e.preventDefault();
    setLabError('');
    setLabOutput('');
    if (!labInput.trim() || !labKey.trim()) {
      setLabError('Inserisci sia il testo che la chiave crittografica.');
      return;
    }
    try {
      if (labMode === 'encrypt') {
        const res = await encryptMessage(labInput, labKey.trim());
        setLabOutput(res);
      } else {
        const res = await decryptMessage(labInput.trim(), labKey.trim());
        setLabOutput(res);
      }
    } catch {
      setLabError(
        labMode === 'decrypt'
          ? 'Chiave errata o messaggio corrotto.'
          : 'Errore durante la cifratura.'
      );
    }
  };

  const formatTime = (ts) => {
    if (!ts) return '';
    return new Date(ts).toLocaleTimeString('it-IT', {
      hour: '2-digit',
      minute: '2-digit'
    });
  };

  // --- RENDER: SCHERMATA DI LOBBY ---
  if (screen === 'lobby') {
    return (
      <div className="min-h-screen bg-[#0B0F19] text-slate-100 flex flex-col items-center justify-center p-4 relative overflow-hidden">
        {/* Background glow */}
        <div className="absolute -top-40 -left-40 w-96 h-96 bg-emerald-500/10 rounded-full blur-3xl pointer-events-none" />
        <div className="absolute -bottom-40 -right-40 w-96 h-96 bg-indigo-500/10 rounded-full blur-3xl pointer-events-none" />

        <div className="w-full max-w-xl relative z-10">
          {/* Header / Brand */}
          <div className="text-center mb-8">
            <div className="inline-flex items-center justify-center w-16 h-16 rounded-2xl bg-gradient-to-br from-emerald-500/20 to-indigo-500/20 border border-emerald-500/30 mb-4 shadow-lg shadow-emerald-950/50">
              <ShieldCheck className="w-8 h-8 text-emerald-400" />
            </div>
            <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-white">
              Cipher<span className="text-emerald-400">Link</span>
            </h1>
            <p className="text-slate-400 mt-2 text-sm sm:text-base">
              Messaggistica End-to-End con <span className="text-emerald-300 font-mono">AES-256-GCM</span> &amp; <span className="text-indigo-300 font-mono">PBKDF2</span>
            </p>
          </div>

          {/* Card Principale */}
          <div className="bg-slate-900/80 backdrop-blur-xl border border-slate-800 rounded-2xl p-6 shadow-2xl">
            {/* Switch Tabs */}
            <div className="grid grid-cols-2 gap-2 p-1 bg-slate-950/70 rounded-xl mb-6 border border-slate-800/80">
              <button
                onClick={() => { setLobbyTab('create'); setErrorBanner(''); }}
                className={`py-2.5 px-3 rounded-lg text-sm font-medium transition-all flex items-center justify-center gap-2 ${
                  lobbyTab === 'create'
                    ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 shadow-sm'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                <Sparkles className="w-4 h-4" />
                Crea Nuova Stanza
              </button>
              <button
                onClick={() => { setLobbyTab('join'); setErrorBanner(''); }}
                className={`py-2.5 px-3 rounded-lg text-sm font-medium transition-all flex items-center justify-center gap-2 ${
                  lobbyTab === 'join'
                    ? 'bg-indigo-500/15 text-indigo-300 border border-indigo-500/30 shadow-sm'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                <Key className="w-4 h-4" />
                Entra in una Stanza
              </button>
            </div>

            {errorBanner && (
              <div className="mb-4 p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-xs flex items-center gap-2">
                <AlertCircle className="w-4 h-4 shrink-0" />
                <span>{errorBanner}</span>
              </div>
            )}

            {lobbyTab === 'create' ? (
              <div className="space-y-4">
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <label className="text-xs font-medium text-slate-400 uppercase tracking-wider">
                      Codice Stanza Usa e Getta
                    </label>
                    <button
                      type="button"
                      onClick={() => setRoomCode(generateRoomCode())}
                      className="text-xs text-emerald-400 hover:text-emerald-300 flex items-center gap-1"
                    >
                      <RefreshCw className="w-3 h-3" /> Rigenera
                    </button>
                  </div>
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      readOnly
                      value={roomCode}
                      className="flex-1 bg-slate-950 border border-slate-700 rounded-xl px-4 py-3 font-mono text-base sm:text-lg font-semibold text-white tracking-widest focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => copyToClipboard(roomCode, 'room')}
                      className="px-3 py-3 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-xl text-xs font-medium text-slate-200 transition-colors flex items-center gap-1.5 shrink-0"
                      title="Copia solo Codice Stanza"
                    >
                      {copiedId === 'room' ? (
                        <>
                          <Check className="w-4 h-4 text-emerald-400" />
                          <span className="hidden sm:inline text-emerald-300">Copiato</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-4 h-4" />
                          <span className="hidden sm:inline">Copia solo Codice Stanza</span>
                        </>
                      )}
                    </button>
                  </div>
                </div>

                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <label className="text-xs font-medium text-slate-400 uppercase tracking-wider">
                      Chiave Crittografica di Sessione (256-bit)
                    </label>
                    <button
                      type="button"
                      onClick={() => setSessionKey(generateSessionKey())}
                      className="text-xs text-emerald-400 hover:text-emerald-300 flex items-center gap-1"
                    >
                      <RefreshCw className="w-3 h-3" /> Nuova Chiave
                    </button>
                  </div>
                  <div className="flex items-center gap-2">
                    <div className="relative flex-1">
                      <input
                        type={showKeyLobby ? 'text' : 'password'}
                        readOnly
                        value={sessionKey}
                        className="w-full bg-slate-950 border border-emerald-500/30 rounded-xl pl-4 pr-10 py-3 font-mono text-xs sm:text-sm text-emerald-300 focus:outline-none"
                      />
                      <button
                        type="button"
                        onClick={() => setShowKeyLobby((v) => !v)}
                        className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-emerald-300 p-1"
                        title={showKeyLobby ? 'Nascondi chiave' : 'Mostra chiave'}
                      >
                        {showKeyLobby ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                    <button
                      type="button"
                      onClick={() => copyToClipboard(sessionKey, 'key')}
                      className="px-3 py-3 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-xl text-xs font-medium text-slate-200 transition-colors flex items-center gap-1.5 shrink-0"
                      title="Copia solo Chiave"
                    >
                      {copiedId === 'key' ? (
                        <>
                          <Check className="w-4 h-4 text-emerald-400" />
                          <span className="hidden sm:inline text-emerald-300">Copiata</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-4 h-4" />
                          <span className="hidden sm:inline">Copia solo Chiave</span>
                        </>
                      )}
                    </button>
                  </div>

                  {/* Impronta Sessione Anteprima */}
                  {fingerprint && (
                    <div className="mt-2.5 px-3 py-2 rounded-xl bg-slate-950/80 border border-slate-800 flex items-center justify-between gap-2 text-[11px]">
                      <span className="text-slate-400 flex items-center gap-1.5">
                        <Fingerprint className="w-3.5 h-3.5 text-emerald-400" />
                        Impronta Chiave (SHA-256)
                      </span>
                      <span className="font-mono text-emerald-300 tracking-wider">
                        {fingerprint.symbols} <span className="text-slate-500">•</span> {fingerprint.hex}
                      </span>
                    </div>
                  )}

                  {/* Selettore TTL Stanza */}
                  <div className="mt-4">
                    <label className="text-xs font-medium text-slate-400 uppercase tracking-wider flex items-center gap-1.5 mb-2">
                      <Clock className="w-3.5 h-3.5 text-indigo-400" />
                      Scadenza Automatica Stanza (TTL)
                    </label>
                    <div className="grid grid-cols-3 gap-2">
                      {[
                        { label: '15 min', value: 15 },
                        { label: '1 ora', value: 60 },
                        { label: '24 ore', value: 1440 }
                      ].map((opt) => (
                        <button
                          key={opt.value}
                          type="button"
                          onClick={() => setSelectedTtlMinutes(opt.value)}
                          className={`py-2 px-3 rounded-xl text-xs font-medium border transition-all ${
                            selectedTtlMinutes === opt.value
                              ? 'bg-indigo-500/20 text-indigo-300 border-indigo-500/50'
                              : 'bg-slate-950 text-slate-400 border-slate-800 hover:border-slate-700 hover:text-slate-200'
                          }`}
                        >
                          {opt.label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <p className="text-[11px] text-amber-300/80 mt-3 leading-relaxed bg-amber-500/10 border border-amber-500/20 rounded-xl p-2.5">
                    💡 <strong>Suggerimento sicurezza:</strong> condividi la <strong>chiave su un canale diverso</strong> dal codice stanza. La chiave resta solo nella memoria temporanea di questa scheda (non viene salvata in localStorage).
                  </p>
                </div>

                <button
                  type="button"
                  onClick={handleCreateRoom}
                  disabled={!authReady}
                  className="w-full mt-2 py-3.5 px-4 bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 font-semibold rounded-xl transition-all flex items-center justify-center gap-2 shadow-lg shadow-emerald-950/50"
                >
                  <Lock className="w-4 h-4" />
                  Apri Stanza Cifrata
                  <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            ) : (
              <form onSubmit={handleJoinRoom} className="space-y-4">
                <div>
                  <label className="block text-xs font-medium text-slate-400 uppercase tracking-wider mb-1.5">
                    Codice Stanza (es. K9X2-M4P8)
                  </label>
                  <input
                    type="text"
                    value={joinRoomInput}
                    onChange={(e) => setJoinRoomInput(e.target.value.toUpperCase())}
                    placeholder="K9X2-M4P8"
                    className="w-full bg-slate-950 border border-slate-700 focus:border-indigo-500 rounded-xl px-4 py-3 font-mono text-lg text-white tracking-widest uppercase placeholder:text-slate-600 focus:outline-none transition-colors"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-400 uppercase tracking-wider mb-1.5">
                    Chiave di Sessione <span className="text-slate-500 normal-case">(opzionale)</span>
                  </label>
                  <div className="relative">
                    <input
                      type={showJoinKey ? 'text' : 'password'}
                      value={joinKeyInput}
                      onChange={(e) => setJoinKeyInput(e.target.value)}
                      placeholder="Incolla la chiave o lascia vuoto per decifrare manualmente"
                      className="w-full bg-slate-950 border border-slate-700 focus:border-indigo-500 rounded-xl pl-4 pr-10 py-3 font-mono text-xs sm:text-sm text-indigo-300 placeholder:text-slate-600 focus:outline-none transition-colors"
                    />
                    <button
                      type="button"
                      onClick={() => setShowJoinKey((v) => !v)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-indigo-300 p-1"
                      title={showJoinKey ? 'Nascondi chiave' : 'Mostra chiave'}
                    >
                      {showJoinKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                  <p className="text-[11px] text-slate-400 mt-2">
                    Se lasci la chiave vuota, entrerai in <strong>Modalità Manuale</strong> e vedrai solo il testo cifrato finché non inserisci la chiave su ogni messaggio.
                  </p>
                </div>

                <button
                  type="submit"
                  disabled={!authReady}
                  className="w-full mt-2 py-3.5 px-4 bg-indigo-500 hover:bg-indigo-400 disabled:opacity-50 text-white font-semibold rounded-xl transition-all flex items-center justify-center gap-2 shadow-lg shadow-indigo-950/50"
                >
                  <Unlock className="w-4 h-4" />
                  Entra nella Stanza
                  <ArrowRight className="w-4 h-4" />
                </button>
              </form>
            )}
          </div>

          {/* Pulsante rapido Laboratorio Crittografico */}
          <div className="mt-5 flex justify-center">
            <button
              onClick={() => setLabOpen(true)}
              className="text-xs text-slate-400 hover:text-emerald-300 flex items-center gap-1.5 py-2 px-3 rounded-lg hover:bg-slate-800/50 transition-colors"
            >
              <FlaskConical className="w-3.5 h-3.5" />
              Apri Laboratorio Crittografico Standalone
            </button>
          </div>
        </div>

        {/* Laboratorio Crittografico Drawer */}
        {labOpen && (
          <CryptoLabDrawer
            onClose={() => setLabOpen(false)}
            labMode={labMode}
            setLabMode={setLabMode}
            labInput={labInput}
            setLabInput={setLabInput}
            labKey={labKey}
            setLabKey={setLabKey}
            labOutput={labOutput}
            labError={labError}
            handleLabAction={handleLabAction}
            copyToClipboard={copyToClipboard}
            copiedId={copiedId}
            activeSessionKey={sessionKey}
          />
        )}
      </div>
    );
  }

  // --- RENDER: SCHERMATA DI CHAT CIFRATA ---
  return (
    <div className="min-h-screen h-screen bg-[#0B0F19] text-slate-100 flex flex-col overflow-hidden">
      {/* HEADER */}
      <header className="bg-slate-900/90 backdrop-blur-md border-b border-slate-800 px-3 sm:px-5 py-3 shrink-0 z-20">
        <div className="max-w-6xl mx-auto flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          {/* Left: Room Info & Badges */}
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center shrink-0">
                <Shield className="w-5 h-5 text-emerald-400" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-mono font-bold text-white text-sm tracking-wider">
                    {roomCode}
                  </span>
                  <button
                    type="button"
                    onClick={() => copyToClipboard(roomCode, 'hdr-room')}
                    className="text-slate-400 hover:text-emerald-300 transition-colors"
                    title="Copia codice stanza"
                  >
                    {copiedId === 'hdr-room' ? (
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                  </button>
                </div>
                <div className="flex items-center flex-wrap gap-1.5 text-[11px] text-emerald-400">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                  <span>
                    {participantsCount >= 2
                      ? 'Connesso - Crittografia AES-256-GCM Attiva'
                      : 'In attesa del 2° dispositivo (AES-256-GCM Pronto)'}
                  </span>
                  <span className="text-slate-500 ml-1 inline-flex items-center gap-0.5">
                    <Users className="w-3 h-3" /> {participantsCount}
                  </span>

                  {/* Countdown TTL */}
                  {remainingMs !== null && (
                    <span className="ml-1 inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-indigo-500/15 border border-indigo-500/30 text-indigo-300 font-mono text-[10px]">
                      <Clock className="w-3 h-3" />
                      {formatCountdown(remainingMs)}
                    </span>
                  )}

                  {/* Badge Verifica Impronta */}
                  {fingerprint && (
                    <span
                      className="ml-1 inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 font-mono text-[10px]"
                      title="Confronta questa impronta con l'altro dispositivo per verificare la stessa chiave"
                    >
                      <Fingerprint className="w-3 h-3" />
                      Verifica Impronta: {fingerprint.symbols} ({fingerprint.hex})
                    </span>
                  )}
                </div>
              </div>
            </div>

            {/* Mobile Lab, Destroy & New Key buttons */}
            <div className="flex items-center gap-1.5 lg:hidden">
              <button
                onClick={() => setLabOpen(true)}
                className="p-2 rounded-lg bg-slate-800 border border-slate-700 text-slate-300"
                title="Laboratorio Crittografico"
              >
                <FlaskConical className="w-4 h-4" />
              </button>
              <button
                onClick={() => setShowDestroyConfirm(true)}
                className="p-2 rounded-lg bg-red-500/15 border border-red-500/30 text-red-300"
                title="Autodistruggi Stanza"
              >
                <Flame className="w-4 h-4" />
              </button>
              <button
                onClick={handleRegenerateCommunication}
                className="p-2 rounded-lg bg-slate-800 border border-slate-700 text-amber-300"
                title="Nuova Comunicazione / Rigenera Chiave"
              >
                <RefreshCw className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Right: Dual Switches & Controls */}
          <div className="flex flex-wrap items-center gap-2">
            {/* Switch: Vista Affiancata */}
            <button
              type="button"
              onClick={() => setSideBySide((v) => !v)}
              className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium border transition-all ${
                sideBySide
                  ? 'bg-indigo-500/15 text-indigo-300 border-indigo-500/40'
                  : 'bg-slate-800/70 text-slate-400 border-slate-700 hover:text-slate-200'
              }`}
            >
              <Columns className="w-3.5 h-3.5" />
              <span>Vista Affiancata (Cifrato / Chiaro)</span>
              <span
                className={`w-7 h-4 rounded-full p-0.5 transition-colors flex items-center ${
                  sideBySide ? 'bg-indigo-500 justify-end' : 'bg-slate-600 justify-start'
                }`}
              >
                <span className="w-3 h-3 rounded-full bg-white shadow" />
              </span>
            </button>

            {/* Switch: Decifrazione Automatica */}
            <button
              type="button"
              onClick={() => setAutoDecrypt((v) => !v)}
              className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium border transition-all ${
                autoDecrypt
                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                  : 'bg-amber-500/15 text-amber-300 border-amber-500/40'
              }`}
            >
              {autoDecrypt ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />}
              <span>Decifrazione Automatica</span>
              <span
                className={`w-7 h-4 rounded-full p-0.5 transition-colors flex items-center ${
                  autoDecrypt ? 'bg-emerald-500 justify-end' : 'bg-slate-600 justify-start'
                }`}
              >
                <span className="w-3 h-3 rounded-full bg-white shadow" />
              </span>
            </button>

            {/* Desktop Lab, Copy Key, Destroy & Regenerate */}
            <div className="hidden lg:flex items-center gap-2">
              <button
                onClick={() => copyToClipboard(sessionKey, 'hdr-key')}
                disabled={!sessionKey}
                className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 disabled:opacity-40"
                title="Copia solo Chiave"
              >
                {copiedId === 'hdr-key' ? (
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                ) : (
                  <Key className="w-3.5 h-3.5 text-emerald-400" />
                )}
                <span>Copia solo Chiave</span>
              </button>

              <button
                onClick={() => setLabOpen(true)}
                className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200"
              >
                <FlaskConical className="w-3.5 h-3.5 text-indigo-400" />
                <span>Laboratorio</span>
              </button>

              <button
                onClick={() => setShowDestroyConfirm(true)}
                className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-red-500/15 hover:bg-red-500/25 border border-red-500/30 text-xs text-red-300 font-medium"
              >
                <Flame className="w-3.5 h-3.5" />
                <span>Autodistruggi Stanza</span>
              </button>

              <button
                onClick={handleRegenerateCommunication}
                className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-amber-500/30 text-xs text-amber-300"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Nuova Comunicazione</span>
              </button>
            </div>
          </div>
        </div>
      </header>

      {/* Banner errore globale */}
      {errorBanner && (
        <div className="max-w-6xl w-full mx-auto px-4 pt-3">
          <div className="p-2.5 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-xs flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{errorBanner}</span>
            </div>
            <button onClick={() => setErrorBanner('')} className="hover:text-white">
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>
      )}

      {/* AREA MESSAGGI */}
      <main className="flex-1 overflow-y-auto px-3 sm:px-5 py-4">
        <div className="max-w-6xl mx-auto space-y-4">
          {messages.length === 0 ? (
            <div className="h-full min-h-[40vh] flex flex-col items-center justify-center text-center px-4">
              <div className="w-14 h-14 rounded-2xl bg-slate-900 border border-slate-800 flex items-center justify-center mb-4">
                <Lock className="w-6 h-6 text-emerald-400/80" />
              </div>
              <h2 className="text-lg font-semibold text-slate-200">
                Canale E2EE pronto
              </h2>
              <p className="text-sm text-slate-400 max-w-md mt-1.5 leading-relaxed">
                Ogni messaggio che invii viene cifrato localmente con <span className="font-mono text-emerald-300">AES-256-GCM</span> usando un salt casuale e un IV univoco a 12 byte. Solo chi possiede la chiave di sessione può leggerlo.
              </p>
              <div className="mt-4 inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-slate-900 border border-slate-800 text-xs text-slate-400">
                <span>Codice Stanza:</span>
                <span className="font-mono text-white font-semibold">{roomCode}</span>
              </div>
            </div>
          ) : (
            messages.map((msg) => {
              const isMine = msg.senderId === user?.uid;
              const autoText = autoDecrypt ? decryptedMap[msg.id] : undefined;
              const manualText = manualDecryptedMap[msg.id];
              const resolvedPlaintext = manualText !== undefined ? manualText : autoText;
              const isDecrypted = typeof resolvedPlaintext === 'string';
              const failedAuto = autoDecrypt && decryptedMap[msg.id] === null && manualText === undefined;

              return (
                <div
                  key={msg.id}
                  className={`flex flex-col ${isMine ? 'items-end' : 'items-start'}`}
                >
                  <div className="flex items-center gap-2 mb-1 px-1 text-[11px] text-slate-500">
                    <span>{isMine ? 'Tu' : 'Interlocutore'}</span>
                    <span>•</span>
                    <span>{formatTime(msg.timestamp)}</span>
                    <span className="font-mono text-slate-600">{msg.algo || 'AES-256-GCM'}</span>
                  </div>

                  {/* Contenitore Messaggio */}
                  <div
                    className={`w-full ${
                      sideBySide ? 'max-w-4xl grid grid-cols-1 md:grid-cols-2 gap-2.5' : 'max-w-xl'
                    }`}
                  >
                    {/* COLONNA / VISTA TESTO CIFRATO */}
                    {sideBySide && (
                      <div className="bg-slate-950/90 border border-indigo-500/25 rounded-2xl p-3.5 shadow-sm">
                        <div className="flex items-center justify-between mb-1.5">
                          <span className="text-[10px] font-mono uppercase tracking-wider text-indigo-400 flex items-center gap-1">
                            <Lock className="w-3 h-3" /> Payload Cifrato (Base64)
                          </span>
                          <button
                            onClick={() => copyToClipboard(msg.ciphertext, `c-${msg.id}`)}
                            className="text-slate-500 hover:text-indigo-300 transition-colors"
                            title="Copia testo cifrato"
                          >
                            {copiedId === `c-${msg.id}` ? (
                              <Check className="w-3.5 h-3.5 text-emerald-400" />
                            ) : (
                              <Copy className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </div>
                        <p className="font-mono text-[11px] text-indigo-200/80 break-all leading-relaxed select-all">
                          {msg.ciphertext}
                        </p>
                      </div>
                    )}

                    {/* COLONNA / VISTA TESTO IN CHIARO O BLOCCATO */}
                    <div
                      className={`rounded-2xl p-3.5 border shadow-sm ${
                        isDecrypted
                          ? isMine
                            ? 'bg-emerald-500/10 border-emerald-500/30 text-slate-100'
                            : 'bg-slate-900 border-emerald-500/25 text-slate-100'
                          : 'bg-slate-950/90 border-amber-500/30 text-amber-100'
                      }`}
                    >
                      {isDecrypted ? (
                        <>
                          <div className="flex items-center justify-between mb-1.5">
                            <span className="text-[10px] font-mono uppercase tracking-wider text-emerald-400 flex items-center gap-1">
                              <Unlock className="w-3 h-3" />
                              {manualText !== undefined ? 'Decifrato Manualmente' : 'Decifrato (Verificato)'}
                            </span>
                          </div>
                          <p className="text-sm sm:text-[15px] leading-relaxed whitespace-pre-wrap break-words">
                            {resolvedPlaintext}
                          </p>
                          {!sideBySide && (
                            <div className="mt-2 pt-2 border-t border-slate-800/80 flex items-center justify-between text-[10px] text-slate-500 font-mono">
                              <span className="truncate max-w-[80%]">
                                {msg.ciphertext}
                              </span>
                              <button
                                onClick={() => copyToClipboard(msg.ciphertext, `cs-${msg.id}`)}
                                className="hover:text-indigo-300 shrink-0 ml-2"
                                title="Copia payload cifrato"
                              >
                                {copiedId === `cs-${msg.id}` ? (
                                  <Check className="w-3 h-3 text-emerald-400" />
                                ) : (
                                  <Copy className="w-3 h-3" />
                                )}
                              </button>
                            </div>
                          )}
                        </>
                      ) : (
                        <div className="space-y-2.5">
                          <div className="flex items-center justify-between">
                            <span className="text-[10px] font-mono uppercase tracking-wider text-amber-400 flex items-center gap-1">
                              <ShieldAlert className="w-3 h-3" />
                              {failedAuto ? 'Chiave Errata' : 'Messaggio Cifrato (Modalità Manuale)'}
                            </span>
                          </div>

                          {!sideBySide && (
                            <p className="font-mono text-[11px] text-amber-200/80 break-all bg-slate-900/70 p-2 rounded-lg border border-slate-800">
                              {msg.ciphertext}
                            </p>
                          )}

                          <button
                            onClick={() => {
                              setManualModalMsg(msg);
                              setManualKeyAttempt('');
                              setManualModalError('');
                            }}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-amber-200 text-xs font-medium transition-colors"
                          >
                            <Key className="w-3.5 h-3.5" />
                            Decripta Manualmente
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              );
            })
          )}
          <div ref={messagesEndRef} />
        </div>
      </main>

      {/* AREA COMPOSIZIONE (NORMALE <-> CIFRATO) */}
      <footer className="bg-slate-900/95 backdrop-blur-md border-t border-slate-800 px-3 sm:px-5 py-3 shrink-0">
        <div className="max-w-6xl mx-auto">
          {/* Live Ciphertext Preview */}
          {livePreview && (
            <div className="mb-2.5 p-2.5 rounded-xl bg-slate-950 border border-indigo-500/30 flex items-start gap-2.5">
              <Terminal className="w-4 h-4 text-indigo-400 shrink-0 mt-0.5" />
              <div className="min-w-0 flex-1">
                <span className="text-[10px] font-mono uppercase tracking-wider text-indigo-400 block mb-0.5">
                  Anteprima Live Payload Cifrato (AES-256-GCM)
                </span>
                <p className="font-mono text-[11px] text-indigo-200/85 truncate">
                  {livePreview}
                </p>
              </div>
            </div>
          )}

          <form onSubmit={handleSendMessage} className="flex items-end gap-2.5">
            <div className="flex-1 relative">
              <textarea
                rows={1}
                value={inputText}
                onChange={(e) => setInputText(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !e.shiftKey) {
                    e.preventDefault();
                    handleSendMessage(e);
                  }
                }}
                placeholder={
                  sessionKey
                    ? 'Scrivi un messaggio in chiaro (verrà cifrato in AES-256-GCM prima dell’invio)...'
                    : 'Imposta prima la chiave di sessione nel Laboratorio o rientra con la chiave...'
                }
                className="w-full resize-none bg-slate-950 border border-slate-700 focus:border-emerald-500 rounded-xl px-4 py-3 text-sm text-white placeholder:text-slate-500 focus:outline-none transition-colors"
              />
            </div>

            <button
              type="submit"
              disabled={isSending || !inputText.trim() || !sessionKey}
              className="py-3 px-4 sm:px-5 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-40 text-slate-950 font-semibold text-sm flex items-center gap-2 transition-all shadow-lg shadow-emerald-950/40 shrink-0"
            >
              <Send className="w-4 h-4" />
              <span className="hidden sm:inline">Cifra &amp; Invia</span>
            </button>
          </form>
        </div>
      </footer>

      {/* MODALE DECIFRAZIONE MANUALE */}
      {manualModalMsg && (
        <div className="fixed inset-0 bg-black/75 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-slate-900 border border-slate-700 rounded-2xl p-5 shadow-2xl">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-base font-semibold text-white flex items-center gap-2">
                <Key className="w-4 h-4 text-amber-400" />
                Decifrazione Manuale
              </h3>
              <button
                onClick={() => setManualModalMsg(null)}
                className="text-slate-400 hover:text-white"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <p className="text-xs text-slate-400 mb-3">
              Incolla la chiave di sessione per decifrare localmente questo singolo payload AES-256-GCM.
            </p>

            <div className="p-2.5 rounded-xl bg-slate-950 border border-slate-800 mb-4">
              <p className="font-mono text-[10px] text-indigo-300/80 break-all line-clamp-3">
                {manualModalMsg.ciphertext}
              </p>
            </div>

            <form onSubmit={handleManualDecryptSubmit} className="space-y-3">
              <input
                type="password"
                value={manualKeyAttempt}
                onChange={(e) => setManualKeyAttempt(e.target.value)}
                placeholder="Incolla qui la chiave di sessione..."
                autoFocus
                className="w-full bg-slate-950 border border-slate-700 focus:border-amber-500 rounded-xl px-3.5 py-2.5 font-mono text-xs text-white focus:outline-none"
              />
              {manualModalError && (
                <div className="p-2.5 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-xs flex items-center gap-2">
                  <AlertCircle className="w-4 h-4 shrink-0" />
                  <span>{manualModalError}</span>
                </div>
              )}
              <div className="flex items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setManualModalMsg(null)}
                  className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium"
                >
                  Annulla
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-semibold flex items-center gap-1.5"
                >
                  <Unlock className="w-3.5 h-3.5" />
                  Decripta
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODALE CONFERMA AUTODISTRUZIONE STANZA */}
      {showDestroyConfirm && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="w-full max-w-sm bg-slate-900 border border-red-500/40 rounded-2xl p-5 shadow-2xl">
            <div className="flex items-center gap-2.5 text-red-400 mb-3">
              <div className="w-9 h-9 rounded-xl bg-red-500/15 border border-red-500/30 flex items-center justify-center">
                <Flame className="w-5 h-5" />
              </div>
              <h3 className="text-base font-bold text-white">Autodistruggi Stanza?</h3>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed mb-5">
              Tutti i messaggi cifrati e i dati della stanza <span className="font-mono text-white font-semibold">{roomCode}</span> verranno eliminati definitivamente per entrambi i dispositivi. L&apos;operazione non è reversibile.
            </p>
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowDestroyConfirm(false)}
                disabled={isDestroying}
                className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium"
              >
                Annulla
              </button>
              <button
                type="button"
                onClick={() => handleSelfDestructRoom(false)}
                disabled={isDestroying}
                className="px-4 py-2 rounded-xl bg-red-500 hover:bg-red-400 disabled:opacity-50 text-white text-xs font-semibold flex items-center gap-1.5"
              >
                <Flame className="w-3.5 h-3.5" />
                {isDestroying ? 'Eliminazione...' : 'Conferma Autodistruzione'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* DRAWER LABORATORIO CRITTOGRAFICO */}
      {labOpen && (
        <CryptoLabDrawer
          onClose={() => setLabOpen(false)}
          labMode={labMode}
          setLabMode={setLabMode}
          labInput={labInput}
          setLabInput={setLabInput}
          labKey={labKey}
          setLabKey={setLabKey}
          labOutput={labOutput}
          labError={labError}
          handleLabAction={handleLabAction}
          copyToClipboard={copyToClipboard}
          copiedId={copiedId}
          activeSessionKey={sessionKey}
        />
      )}
    </div>
  );
}

// --- COMPONENTE DRAWER: LABORATORIO CRITTOGRAFICO ---
function CryptoLabDrawer({
  onClose,
  labMode,
  setLabMode,
  labInput,
  setLabInput,
  labKey,
  setLabKey,
  labOutput,
  labError,
  handleLabAction,
  copyToClipboard,
  copiedId,
  activeSessionKey
}) {
  return (
    <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex justify-end">
      <div className="w-full max-w-md h-full bg-slate-900 border-l border-slate-800 p-5 flex flex-col shadow-2xl overflow-y-auto">
        <div className="flex items-center justify-between mb-5">
          <div className="flex items-center gap-2">
            <FlaskConical className="w-5 h-5 text-indigo-400" />
            <h2 className="text-lg font-bold text-white">Laboratorio Crittografico</h2>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <p className="text-xs text-slate-400 mb-4 leading-relaxed">
          Cifra o decifra qualsiasi testo offline con <span className="font-mono text-emerald-300">AES-256-GCM</span> e <span className="font-mono text-indigo-300">PBKDF2 (100.000 iterazioni)</span> senza inviarlo in chat.
        </p>

        {/* Modalità Cifra / Decifra */}
        <div className="grid grid-cols-2 gap-2 p-1 bg-slate-950 rounded-xl border border-slate-800 mb-4">
          <button
            type="button"
            onClick={() => setLabMode('encrypt')}
            className={`py-2 rounded-lg text-xs font-medium flex items-center justify-center gap-1.5 transition-all ${
              labMode === 'encrypt'
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            <Lock className="w-3.5 h-3.5" /> Cifra Testo
          </button>
          <button
            type="button"
            onClick={() => setLabMode('decrypt')}
            className={`py-2 rounded-lg text-xs font-medium flex items-center justify-center gap-1.5 transition-all ${
              labMode === 'decrypt'
                ? 'bg-indigo-500/20 text-indigo-300 border border-indigo-500/30'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            <Unlock className="w-3.5 h-3.5" /> Decifra Payload
          </button>
        </div>

        <form onSubmit={handleLabAction} className="space-y-4 flex-1 flex flex-col">
          <div>
            <div className="flex items-center justify-between mb-1.5">
              <label className="text-xs font-medium text-slate-400 uppercase tracking-wider">
                Chiave / Password
              </label>
              {activeSessionKey && (
                <button
                  type="button"
                  onClick={() => setLabKey(activeSessionKey)}
                  className="text-[11px] text-emerald-400 hover:text-emerald-300"
                >
                  Usa chiave di sessione
                </button>
              )}
            </div>
            <input
              type="text"
              value={labKey}
              onChange={(e) => setLabKey(e.target.value)}
              placeholder="Inserisci la chiave crittografica..."
              className="w-full bg-slate-950 border border-slate-700 focus:border-indigo-500 rounded-xl px-3.5 py-2.5 font-mono text-xs text-white focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-400 uppercase tracking-wider mb-1.5">
              {labMode === 'encrypt' ? 'Testo in chiaro' : 'Payload Base64 Cifrato'}
            </label>
            <textarea
              rows={4}
              value={labInput}
              onChange={(e) => setLabInput(e.target.value)}
              placeholder={
                labMode === 'encrypt'
                  ? 'Scrivi il testo da cifrare...'
                  : 'Incolla qui il testo cifrato in Base64...'
              }
              className="w-full bg-slate-950 border border-slate-700 focus:border-indigo-500 rounded-xl px-3.5 py-2.5 text-xs font-mono text-white focus:outline-none"
            />
          </div>

          <button
            type="submit"
            className={`w-full py-2.5 rounded-xl font-semibold text-sm flex items-center justify-center gap-2 transition-colors ${
              labMode === 'encrypt'
                ? 'bg-emerald-500 hover:bg-emerald-400 text-slate-950'
                : 'bg-indigo-500 hover:bg-indigo-400 text-white'
            }`}
          >
            {labMode === 'encrypt' ? (
              <>
                <Lock className="w-4 h-4" /> Esegui Cifratura AES-256
              </>
            ) : (
              <>
                <Unlock className="w-4 h-4" /> Esegui Decifrazione
              </>
            )}
          </button>

          {labError && (
            <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-xs flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{labError}</span>
            </div>
          )}

          {labOutput && (
            <div className="p-3.5 rounded-xl bg-slate-950 border border-emerald-500/30 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-mono uppercase tracking-wider text-emerald-400">
                  Risultato {labMode === 'encrypt' ? 'Cifrato' : 'Decifrato'}
                </span>
                <button
                  type="button"
                  onClick={() => copyToClipboard(labOutput, 'lab-out')}
                  className="text-slate-400 hover:text-emerald-300 flex items-center gap-1 text-[11px]"
                >
                  {copiedId === 'lab-out' ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-400" /> Copiato
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" /> Copia
                    </>
                  )}
                </button>
              </div>
              <p className="font-mono text-xs text-slate-100 break-all whitespace-pre-wrap select-all">
                {labOutput}
              </p>
            </div>
          )}
        </form>
      </div>
    </div>
  );
}

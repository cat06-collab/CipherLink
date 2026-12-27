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

// --- INIZIALIZZAZIONE FIREBASE (COMPATIBILE CON VERCEL / VITE) ---
function resolveFirebaseConfig() {
  try {
    if (typeof __firebase_config !== 'undefined' && __firebase_config) {
      return JSON.parse(__firebase_config);
    }
  } catch {
    // Ignora eventuale JSON non valido in ambiente esterno
  }

  // Accesso statico obbligatorio per la sostituzione a build-time di Vite/Vercel
  let env: Record<string, string | undefined> = {};
  try {
    env = {
      VITE_FIREBASE_API_KEY: import.meta.env.VITE_FIREBASE_API_KEY,
      VITE_FIREBASE_AUTH_DOMAIN: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN,
      VITE_FIREBASE_PROJECT_ID: import.meta.env.VITE_FIREBASE_PROJECT_ID,
      VITE_FIREBASE_STORAGE_BUCKET: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET,
      VITE_FIREBASE_MESSAGING_SENDER_ID: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID,
      VITE_FIREBASE_APP_ID: import.meta.env.VITE_FIREBASE_APP_ID,
      VITE_APP_ID: import.meta.env.VITE_APP_ID
    };
  } catch {
    env = {};
  }

  const config = {
    apiKey: env.VITE_FIREBASE_API_KEY,
    authDomain: env.VITE_FIREBASE_AUTH_DOMAIN,
    projectId: env.VITE_FIREBASE_PROJECT_ID,
    storageBucket: env.VITE_FIREBASE_STORAGE_BUCKET,
    messagingSenderId: env.VITE_FIREBASE_MESSAGING_SENDER_ID,
    appId: env.VITE_FIREBASE_APP_ID
  };
  if (!config.apiKey || !config.projectId) {
    return null;
  }
  return { config, appId: env.VITE_APP_ID };
}

const resolvedFirebase = resolveFirebaseConfig();
const firebaseConfig =
  resolvedFirebase && 'config' in resolvedFirebase
    ? resolvedFirebase.config
    : resolvedFirebase;
const app = firebaseConfig ? initializeApp(firebaseConfig) : null;
const auth = app ? getAuth(app) : null;
const db = app ? getFirestore(app) : null;
const appId =
  typeof __app_id !== 'undefined'
    ? __app_id
    : (resolvedFirebase && 'appId' in resolvedFirebase && resolvedFirebase.appId) ||
      'cipherlink-prod';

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
  const bytes = new Uint8Array(32);
  window.crypto.getRandomValues(bytes);
  return arrayBufferToBase64(bytes.buffer)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

const FINGERPRINT_SYMBOLS = ['◈', '◉', '⬡', '⬢', '◇', '◆', '▲', '▼', '★', '✦', '⚡', '◎', '⟐', '⟠', '⬟'];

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

export default function App() {
  const [user, setUser] = useState(null);
  const [authReady, setAuthReady] = useState(!firebaseConfig);
  const [screen, setScreen] = useState('lobby');
  const [lobbyTab, setLobbyTab] = useState('create');
  const [roomCode, setRoomCode] = useState('');
  const [sessionKey, setSessionKey] = useState('');
  const [showKeyLobby, setShowKeyLobby] = useState(false);
  const [showJoinKey, setShowJoinKey] = useState(false);
  const [joinRoomInput, setJoinRoomInput] = useState('');
  const [joinKeyInput, setJoinKeyInput] = useState('');
  const [errorBanner, setErrorBanner] = useState('');

  const [selectedTtlMinutes, setSelectedTtlMinutes] = useState(60);
  const [roomExpiresAt, setRoomExpiresAt] = useState(null);
  const [remainingMs, setRemainingMs] = useState(null);
  const [fingerprint, setFingerprint] = useState(null);
  const [isDestroying, setIsDestroying] = useState(false);
  const [showDestroyConfirm, setShowDestroyConfirm] = useState(false);

  const [messages, setMessages] = useState([]);
  const [participantsCount, setParticipantsCount] = useState(1);
  const [inputText, setInputText] = useState('');
  const [livePreview, setLivePreview] = useState('');
  const [isSending, setIsSending] = useState(false);

  const [sideBySide, setSideBySide] = useState(true);
  const [autoDecrypt, setAutoDecrypt] = useState(true);
  const [decryptedMap, setDecryptedMap] = useState({});
  const [manualDecryptedMap, setManualDecryptedMap] = useState({});

  const [manualModalMsg, setManualModalMsg] = useState(null);
  const [manualKeyAttempt, setManualKeyAttempt] = useState('');
  const [manualModalError, setManualModalError] = useState('');

  const [labOpen, setLabOpen] = useState(false);
  const [labMode, setLabMode] = useState('encrypt');
  const [labInput, setLabInput] = useState('');
  const [labKey, setLabKey] = useState('');
  const [labOutput, setLabOutput] = useState('');
  const [labError, setLabError] = useState('');

  const [copiedId, setCopiedId] = useState(null);
  const messagesEndRef = useRef(null);

  useEffect(() => {
    if (!auth || !db) return;
    const initAuth = async () => {
      try {
        if (typeof __initial_auth_token !== 'undefined' && __initial_auth_token) {
          await signInWithCustomToken(auth, __initial_auth_token);
        } else {
          await signInAnonymously(auth);
        }
      } catch (err) {
        console.error('Errore autenticazione:', err);
        setErrorBanner('Autenticazione Firebase fallita: abilita Anonymous Auth in Firebase Console.');
      }
    };
    initAuth();

    const unsubscribe = onAuthStateChanged(auth, (currentUser) => {
      setUser(currentUser);
      setAuthReady(true);
    });
    return () => unsubscribe();
  }, []);

  useEffect(() => {
    if (!roomCode && screen === 'lobby') {
      setRoomCode(generateRoomCode());
      setSessionKey(generateSessionKey());
    }
  }, [roomCode, screen]);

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

  useEffect(() => {
    if (!user || !db || screen !== 'chat' || !roomCode) return;

    const normalizedRoom = roomCode.trim().toUpperCase();
    const metaDocRef = doc(db, 'artifacts', appId, 'public', 'data', 'cipherlink_rooms', normalizedRoom);

    const unsubMeta = onSnapshot(metaDocRef, (snap) => {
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
      if (data.expiresAt) setRoomExpiresAt(data.expiresAt);
    });

    const messagesRef = collection(db, 'artifacts', appId, 'public', 'data', `cipherlink_msg_${normalizedRoom}`);
    const unsubMessages = onSnapshot(messagesRef, (snapshot) => {
      const fetched = snapshot.docs.map((d) => ({ id: d.id, ...d.data() }));
      fetched.sort((a, b) => (a.timestamp || 0) - (b.timestamp || 0));
      setMessages(fetched);
    });

    const peersRef = collection(db, 'artifacts', appId, 'public', 'data', `cipherlink_peers_${normalizedRoom}`);
    const unsubPeers = onSnapshot(peersRef, (snapshot) => {
      setParticipantsCount(snapshot.docs.length || 1);
    });

    return () => {
      unsubMeta();
      unsubMessages();
      unsubPeers();
    };
  }, [user, screen, roomCode]);

  useEffect(() => {
    if (!autoDecrypt || !sessionKey || messages.length === 0) return;
    let cancelled = false;
    const runDecrypt = async () => {
      const nextMap = {};
      for (const msg of messages) {
        if (!msg.ciphertext) continue;
        try {
          nextMap[msg.id] = await decryptMessage(msg.ciphertext, sessionKey);
        } catch {
          nextMap[msg.id] = null;
        }
      }
      if (!cancelled) setDecryptedMap(nextMap);
    };
    runDecrypt();
    return () => {
      cancelled = true;
    };
  }, [messages, sessionKey, autoDecrypt]);

  useEffect(() => {
    if (!inputText.trim() || !sessionKey || screen !== 'chat') {
      setLivePreview('');
      return;
    }
    const timer = setTimeout(async () => {
      try {
        setLivePreview(await encryptMessage(inputText, sessionKey));
      } catch {
        setLivePreview('');
      }
    }, 180);
    return () => clearTimeout(timer);
  }, [inputText, sessionKey, screen]);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages.length, sideBySide]);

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

  const registerPeer = async (targetRoom) => {
    if (!user || !db) return;
    const peerDoc = doc(db, 'artifacts', appId, 'public', 'data', `cipherlink_peers_${targetRoom}`, user.uid);
    await setDoc(peerDoc, { uid: user.uid, joinedAt: Date.now() });
  };

  const handleCreateRoom = async () => {
    if (!user || !db) {
      setErrorBanner('Configura le variabili VITE_FIREBASE_* su Vercel prima di creare stanze.');
      return;
    }
    setErrorBanner('');
    const normalized = roomCode.trim().toUpperCase();
    const expiresAt = Date.now() + selectedTtlMinutes * 60 * 1000;
    try {
      const metaDocRef = doc(db, 'artifacts', appId, 'public', 'data', 'cipherlink_rooms', normalized);
      await setDoc(metaDocRef, { createdAt: Date.now(), expiresAt, ttlMinutes: selectedTtlMinutes, destroyed: false });
      await registerPeer(normalized);
      setRoomExpiresAt(expiresAt);
      setDecryptedMap({});
      setManualDecryptedMap({});
      setMessages([]);
      setScreen('chat');
    } catch {
      setErrorBanner('Impossibile creare la stanza. Controlla le regole Firestore.');
    }
  };

  const handleJoinRoom = async (e) => {
    e.preventDefault();
    if (!user || !db) {
      setErrorBanner('Configura le variabili VITE_FIREBASE_* su Vercel prima di entrare.');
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
      setAutoDecrypt(Boolean(providedKey));
      setDecryptedMap({});
      setManualDecryptedMap({});
      setMessages([]);
      setScreen('chat');
    } catch {
      setErrorBanner('Impossibile entrare nella stanza.');
    }
  };

  const handleSelfDestructRoom = async (isAutoExpired = false) => {
    if (!user || !db || !roomCode || isDestroying) return;
    setIsDestroying(true);
    const normalized = roomCode.trim().toUpperCase();
    try {
      const messagesRef = collection(db, 'artifacts', appId, 'public', 'data', `cipherlink_msg_${normalized}`);
      const msgSnap = await getDocs(messagesRef);
      await Promise.all(msgSnap.docs.map((d) => deleteDoc(d.ref)));

      const peersRef = collection(db, 'artifacts', appId, 'public', 'data', `cipherlink_peers_${normalized}`);
      const peersSnap = await getDocs(peersRef);
      await Promise.all(peersSnap.docs.map((d) => deleteDoc(d.ref)));

      const metaDocRef = doc(db, 'artifacts', appId, 'public', 'data', 'cipherlink_rooms', normalized);
      await setDoc(metaDocRef, { destroyed: true, destroyedAt: Date.now() });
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

  const handleSendMessage = async (e) => {
    e.preventDefault();
    if (!inputText.trim() || !user || !db || !roomCode || !sessionKey) return;
    setIsSending(true);
    try {
      const ciphertext = await encryptMessage(inputText, sessionKey);
      const normalized = roomCode.trim().toUpperCase();
      const messagesRef = collection(db, 'artifacts', appId, 'public', 'data', `cipherlink_msg_${normalized}`);
      await addDoc(messagesRef, {
        senderId: user.uid,
        ciphertext,
        timestamp: Date.now(),
        algo: 'AES-256-GCM'
      });
      setInputText('');
      setLivePreview('');
    } finally {
      setIsSending(false);
    }
  };

  const handleManualDecryptSubmit = async (e) => {
    e.preventDefault();
    if (!manualModalMsg || !manualKeyAttempt.trim()) return;
    try {
      const plain = await decryptMessage(manualModalMsg.ciphertext, manualKeyAttempt.trim());
      setManualDecryptedMap((prev) => ({ ...prev, [manualModalMsg.id]: plain }));
      setManualModalMsg(null);
      setManualKeyAttempt('');
      setManualModalError('');
    } catch {
      setManualModalError('Chiave errata o messaggio corrotto.');
    }
  };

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
        setLabOutput(await encryptMessage(labInput, labKey.trim()));
      } else {
        setLabOutput(await decryptMessage(labInput.trim(), labKey.trim()));
      }
    } catch {
      setLabError(labMode === 'decrypt' ? 'Chiave errata o messaggio corrotto.' : 'Errore cifratura.');
    }
  };

  const formatTime = (ts) =>
    ts ? new Date(ts).toLocaleTimeString('it-IT', { hour: '2-digit', minute: '2-digit' }) : '';

  if (!firebaseConfig) {
    return (
      <div className="min-h-screen bg-[#0B0F19] text-slate-100 flex items-center justify-center p-6">
        <div className="max-w-lg w-full bg-slate-900 border border-amber-500/40 rounded-2xl p-6 space-y-4">
          <div className="flex items-center gap-2.5 text-amber-400">
            <AlertCircle className="w-6 h-6" />
            <h1 className="text-xl font-bold text-white">Configurazione Firebase mancante</h1>
          </div>
          <p className="text-sm text-slate-300 leading-relaxed">
            Su Vercel vai in <strong>Settings → Environment Variables</strong> e aggiungi:
          </p>
          <pre className="bg-slate-950 border border-slate-800 rounded-xl p-3 text-xs font-mono text-emerald-300 overflow-x-auto">
{`VITE_FIREBASE_API_KEY=...
VITE_FIREBASE_AUTH_DOMAIN=...
VITE_FIREBASE_PROJECT_ID=...
VITE_FIREBASE_STORAGE_BUCKET=...
VITE_FIREBASE_MESSAGING_SENDER_ID=...
VITE_FIREBASE_APP_ID=...`}
          </pre>
          <p className="text-xs text-slate-400">
            Poi fai <strong>Redeploy</strong> su Vercel. Nel frattempo puoi comunque testare la cifratura offline qui sotto.
          </p>
          <button
            onClick={() => setLabOpen(true)}
            className="w-full py-2.5 rounded-xl bg-indigo-500 hover:bg-indigo-400 text-white text-sm font-semibold flex items-center justify-center gap-2"
          >
            <FlaskConical className="w-4 h-4" /> Apri Laboratorio Crittografico
          </button>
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
      </div>
    );
  }

  if (screen === 'lobby') {
    return (
      <div className="min-h-screen bg-[#0B0F19] text-slate-100 flex flex-col items-center justify-center p-4">
        <div className="w-full max-w-xl">
          <div className="text-center mb-8">
            <div className="inline-flex items-center justify-center w-16 h-16 rounded-2xl bg-emerald-500/15 border border-emerald-500/30 mb-4">
              <ShieldCheck className="w-8 h-8 text-emerald-400" />
            </div>
            <h1 className="text-3xl font-bold text-white">
              Cipher<span className="text-emerald-400">Link</span>
            </h1>
            <p className="text-slate-400 mt-1 text-sm">AES-256-GCM &amp; PBKDF2</p>
          </div>

          <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6">
            <div className="grid grid-cols-2 gap-2 p-1 bg-slate-950 rounded-xl mb-6">
              <button
                onClick={() => { setLobbyTab('create'); setErrorBanner(''); }}
                className={`py-2.5 rounded-lg text-sm font-medium ${
                  lobbyTab === 'create' ? 'bg-emerald-500/20 text-emerald-300' : 'text-slate-400'
                }`}
              >
                <Sparkles className="w-4 h-4 inline mr-1.5" /> Crea Stanza
              </button>
              <button
                onClick={() => { setLobbyTab('join'); setErrorBanner(''); }}
                className={`py-2.5 rounded-lg text-sm font-medium ${
                  lobbyTab === 'join' ? 'bg-indigo-500/20 text-indigo-300' : 'text-slate-400'
                }`}
              >
                <Key className="w-4 h-4 inline mr-1.5" /> Entra
              </button>
            </div>

            {errorBanner && (
              <div className="mb-4 p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-xs">
                {errorBanner}
              </div>
            )}

            {lobbyTab === 'create' ? (
              <div className="space-y-4">
                <div className="flex gap-2">
                  <input readOnly value={roomCode} className="flex-1 bg-slate-950 border border-slate-700 rounded-xl px-4 py-3 font-mono text-white" />
                  <button onClick={() => copyToClipboard(roomCode, 'room')} className="px-3 bg-slate-800 rounded-xl">
                    {copiedId === 'room' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                  </button>
                </div>
                <div className="flex gap-2">
                  <div className="relative flex-1">
                    <input
                      type={showKeyLobby ? 'text' : 'password'}
                      readOnly
                      value={sessionKey}
                      className="w-full bg-slate-950 border border-emerald-500/30 rounded-xl pl-4 pr-10 py-3 font-mono text-xs text-emerald-300"
                    />
                    <button onClick={() => setShowKeyLobby((v) => !v)} className="absolute right-3 top-3.5 text-slate-400">
                      {showKeyLobby ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                  <button onClick={() => copyToClipboard(sessionKey, 'key')} className="px-3 bg-slate-800 rounded-xl">
                    {copiedId === 'key' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                  </button>
                </div>
                {fingerprint && (
                  <div className="px-3 py-2 rounded-xl bg-slate-950 border border-slate-800 flex justify-between text-xs">
                    <span className="text-slate-400 flex items-center gap-1.5"><Fingerprint className="w-3.5 h-3.5 text-emerald-400" /> Impronta</span>
                    <span className="font-mono text-emerald-300">{fingerprint.symbols} • {fingerprint.hex}</span>
                  </div>
                )}
                <div className="grid grid-cols-3 gap-2">
                  {[
                    { label: '15 min', value: 15 },
                    { label: '1 ora', value: 60 },
                    { label: '24 ore', value: 1440 }
                  ].map((opt) => (
                    <button
                      key={opt.value}
                      onClick={() => setSelectedTtlMinutes(opt.value)}
                      className={`py-2 rounded-xl text-xs border ${
                        selectedTtlMinutes === opt.value
                          ? 'bg-indigo-500/20 text-indigo-300 border-indigo-500/50'
                          : 'bg-slate-950 text-slate-400 border-slate-800'
                      }`}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
                <button
                  onClick={handleCreateRoom}
                  disabled={!authReady}
                  className="w-full py-3.5 bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 font-semibold rounded-xl flex items-center justify-center gap-2"
                >
                  <Lock className="w-4 h-4" /> Apri Stanza Cifrata <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            ) : (
              <form onSubmit={handleJoinRoom} className="space-y-4">
                <input
                  value={joinRoomInput}
                  onChange={(e) => setJoinRoomInput(e.target.value.toUpperCase())}
                  placeholder="CODICE-STANZA"
                  className="w-full bg-slate-950 border border-slate-700 rounded-xl px-4 py-3 font-mono text-white"
                />
                <div className="relative">
                  <input
                    type={showJoinKey ? 'text' : 'password'}
                    value={joinKeyInput}
                    onChange={(e) => setJoinKeyInput(e.target.value)}
                    placeholder="Chiave di sessione (opzionale)"
                    className="w-full bg-slate-950 border border-slate-700 rounded-xl pl-4 pr-10 py-3 font-mono text-xs text-indigo-300"
                  />
                  <button type="button" onClick={() => setShowJoinKey((v) => !v)} className="absolute right-3 top-3.5 text-slate-400">
                    {showJoinKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
                <button
                  type="submit"
                  disabled={!authReady}
                  className="w-full py-3.5 bg-indigo-500 hover:bg-indigo-400 disabled:opacity-50 text-white font-semibold rounded-xl flex items-center justify-center gap-2"
                >
                  <Unlock className="w-4 h-4" /> Entra nella Stanza <ArrowRight className="w-4 h-4" />
                </button>
              </form>
            )}
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="h-screen bg-[#0B0F19] text-slate-100 flex flex-col overflow-hidden">
      <header className="bg-slate-900 border-b border-slate-800 px-4 py-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-3">
          <Shield className="w-5 h-5 text-emerald-400" />
          <span className="font-mono font-bold text-sm">{roomCode}</span>
          <span className="text-xs text-slate-400 flex items-center gap-1"><Users className="w-3.5 h-3.5" /> {participantsCount}</span>
          {remainingMs !== null && (
            <span className="text-xs font-mono text-indigo-300 flex items-center gap-1"><Clock className="w-3.5 h-3.5" /> {formatCountdown(remainingMs)}</span>
          )}
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => setSideBySide((v) => !v)} className="px-2.5 py-1.5 rounded-lg bg-slate-800 text-xs flex items-center gap-1">
            <Columns className="w-3.5 h-3.5" /> Affiancata
          </button>
          <button onClick={() => setAutoDecrypt((v) => !v)} className="px-2.5 py-1.5 rounded-lg bg-slate-800 text-xs flex items-center gap-1">
            {autoDecrypt ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />} Auto
          </button>
          <button onClick={() => setShowDestroyConfirm(true)} className="px-2.5 py-1.5 rounded-lg bg-red-500/20 text-red-300 text-xs flex items-center gap-1">
            <Flame className="w-3.5 h-3.5" /> Distruggi
          </button>
          <button onClick={handleRegenerateCommunication} className="px-2.5 py-1.5 rounded-lg bg-slate-800 text-amber-300 text-xs">
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
        </div>
      </header>

      <main className="flex-1 overflow-y-auto p-4 space-y-3 max-w-5xl w-full mx-auto">
        {messages.map((msg) => {
          const plain = manualDecryptedMap[msg.id] !== undefined ? manualDecryptedMap[msg.id] : autoDecrypt ? decryptedMap[msg.id] : undefined;
          const isOk = typeof plain === 'string';
          return (
            <div key={msg.id} className={`grid ${sideBySide ? 'md:grid-cols-2 gap-2' : 'grid-cols-1'}`}>
              {sideBySide && (
                <div className="bg-slate-950 border border-indigo-500/25 rounded-xl p-3 font-mono text-xs text-indigo-200 break-all">
                  {msg.ciphertext}
                </div>
              )}
              <div className={`rounded-xl p-3 border ${isOk ? 'bg-slate-900 border-emerald-500/25' : 'bg-slate-950 border-amber-500/30'}`}>
                {isOk ? (
                  <p className="text-sm">{plain}</p>
                ) : (
                  <button
                    onClick={() => { setManualModalMsg(msg); setManualKeyAttempt(''); setManualModalError(''); }}
                    className="text-xs text-amber-300 flex items-center gap-1"
                  >
                    <ShieldAlert className="w-3.5 h-3.5" /> Decripta Manualmente
                  </button>
                )}
                <span className="text-[10px] text-slate-500 block mt-1">{formatTime(msg.timestamp)}</span>
              </div>
            </div>
          );
        })}
        <div ref={messagesEndRef} />
      </main>

      <footer className="bg-slate-900 border-t border-slate-800 p-3">
        <form onSubmit={handleSendMessage} className="max-w-5xl mx-auto flex gap-2">
          <input
            value={inputText}
            onChange={(e) => setInputText(e.target.value)}
            placeholder="Scrivi un messaggio cifrato..."
            className="flex-1 bg-slate-950 border border-slate-700 rounded-xl px-4 py-2.5 text-sm"
          />
          <button type="submit" disabled={isSending || !inputText.trim() || !sessionKey} className="px-4 py-2.5 bg-emerald-500 text-slate-950 rounded-xl font-semibold text-sm flex items-center gap-1.5 disabled:opacity-40">
            <Send className="w-4 h-4" /> Invia
          </button>
        </form>
      </footer>

      {manualModalMsg && (
        <div className="fixed inset-0 bg-black/75 flex items-center justify-center p-4 z-50">
          <form onSubmit={handleManualDecryptSubmit} className="bg-slate-900 border border-slate-700 rounded-2xl p-5 w-full max-w-sm space-y-3">
            <h3 className="font-semibold text-sm">Decifra messaggio</h3>
            <input type="password" value={manualKeyAttempt} onChange={(e) => setManualKeyAttempt(e.target.value)} placeholder="Chiave di sessione" className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-xs font-mono" />
            {manualModalError && <p className="text-xs text-red-400">{manualModalError}</p>}
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setManualModalMsg(null)} className="px-3 py-1.5 bg-slate-800 rounded-lg text-xs">Annulla</button>
              <button type="submit" className="px-3 py-1.5 bg-amber-500 text-slate-950 rounded-lg text-xs font-semibold">Decripta</button>
            </div>
          </form>
        </div>
      )}

      {showDestroyConfirm && (
        <div className="fixed inset-0 bg-black/75 flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-red-500/40 rounded-2xl p-5 w-full max-w-sm space-y-4">
            <h3 className="font-bold text-white">Autodistruggi Stanza?</h3>
            <p className="text-xs text-slate-300">Eliminerà messaggi e dati della stanza {roomCode}.</p>
            <div className="flex justify-end gap-2">
              <button onClick={() => setShowDestroyConfirm(false)} className="px-3 py-1.5 bg-slate-800 rounded-lg text-xs">Annulla</button>
              <button onClick={() => handleSelfDestructRoom(false)} className="px-3 py-1.5 bg-red-500 text-white rounded-lg text-xs font-semibold">Conferma</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function CryptoLabDrawer({ onClose, labMode, setLabMode, labInput, setLabInput, labKey, setLabKey, labOutput, labError, handleLabAction, copyToClipboard, copiedId }) {
  return (
    <div className="fixed inset-0 bg-black/70 flex justify-end z-50">
      <form onSubmit={handleLabAction} className="w-full max-w-md bg-slate-900 h-full p-5 space-y-4 overflow-y-auto">
        <div className="flex justify-between items-center">
          <h2 className="font-bold flex items-center gap-2"><Terminal className="w-4 h-4 text-indigo-400" /> Lab Crittografico</h2>
          <button type="button" onClick={onClose}><X className="w-5 h-5" /></button>
        </div>
        <div className="grid grid-cols-2 gap-2">
          <button type="button" onClick={() => setLabMode('encrypt')} className={`py-2 rounded-lg text-xs ${labMode === 'encrypt' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-950'}`}>Cifra</button>
          <button type="button" onClick={() => setLabMode('decrypt')} className={`py-2 rounded-lg text-xs ${labMode === 'decrypt' ? 'bg-indigo-500/20 text-indigo-300' : 'bg-slate-950'}`}>Decifra</button>
        </div>
        <input value={labKey} onChange={(e) => setLabKey(e.target.value)} placeholder="Chiave" className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-xs font-mono" />
        <textarea rows={4} value={labInput} onChange={(e) => setLabInput(e.target.value)} placeholder="Testo o payload" className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3 py-2 text-xs font-mono" />
        <button type="submit" className="w-full py-2.5 bg-emerald-500 text-slate-950 rounded-xl text-sm font-semibold">Esegui</button>
        {labError && <p className="text-xs text-red-400">{labError}</p>}
        {labOutput && (
          <div className="bg-slate-950 border border-emerald-500/30 rounded-xl p-3 space-y-2">
            <button type="button" onClick={() => copyToClipboard(labOutput, 'lab')} className="text-xs text-emerald-300 flex items-center gap-1">
              {copiedId === 'lab' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />} Copia
            </button>
            <p className="font-mono text-xs break-all">{labOutput}</p>
          </div>
        )}
      </form>
    </div>
  );
}

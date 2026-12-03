import { useEffect, useState } from 'react';
import { ShieldCheck, Lock, Warning } from './Icons.jsx';
import { getStyxChat } from '../lib/styx-adapter.js';
import { peerNamespace } from '../lib/ns.js';
import { describeUnlockError } from '../lib/unlock-errors.js';
import { assertIdentityPassword } from '../../../../src/storage/encrypted-key-store.js';

export default function UnlockScreen({ onUnlock }) {
  const [firstRun, setFirstRun] = useState(null); // null = loading
  const [alias, setAlias] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null); // null | { message, actions }

  useEffect(() => {
    let alive = true;
    getStyxChat()
      .then((S) => S.hasIdentity({ ns: peerNamespace() }))
      .then((has) => { if (alive) setFirstRun(!has); })
      .catch(() => { if (alive) setFirstRun(true); });
    return () => { alive = false; };
  }, []);

  const submit = async (e) => {
    e.preventDefault();
    if (busy) return;
    setError(null);
    setBusy(true);
    try {
      assertIdentityPassword(password, { existing: !firstRun });
      await onUnlock({ password, alias, firstRun });
    } catch (err) {
      // Never show err.message: map the stable code to a safe Italian message
      // (US-001); technical details reach development logs only.
      setError(describeUnlockError(err));
      setBusy(false);
    }
  };

  if (firstRun === null) {
    return (
      <div className="loading-screen">
        <span className="spinner" />
        <span>Carico Styx Chat…</span>
      </div>
    );
  }

  return (
    <div className="unlock">
      <div className="unlock-card">
        <div className="unlock-logo"><ShieldCheck size={30} /></div>
        <div className="unlock-title">Styx Chat</div>
        <p className="unlock-sub">Messaggistica sovrana, end-to-end</p>

        <form className="unlock-form" onSubmit={submit}>
          <div className="unlock-title" style={{ fontSize: 19, textAlign: 'center', margin: 0 }}>
            {firstRun ? 'Crea la tua identità' : 'Bentornato'}
          </div>
          <p className="unlock-sub" style={{ margin: '0 0 6px', textAlign: 'center' }}>
            {firstRun
              ? 'Scegli un alias e una password di 15–1024 caratteri Unicode. Preferisci una frase unica con parole scelte casualmente: la sola lunghezza non garantisce robustezza.'
              : 'Inserisci la password originale, anche se breve, per decifrare la chiave d’identità. Le password esistenti non vengono cambiate automaticamente; è consigliato sostituire quelle deboli.'}
          </p>
          <p className="unlock-sub" id="password-help">
            La password protegge soltanto la chiave d’identità con PBKDF2-SHA256 e AES-GCM;
            messaggi, rubrica e stato delle conversazioni non sono ancora cifrati nello storage locale.
            Non usare questa demo per dati sensibili. Nessuna cancellazione sicura è garantita.
          </p>

          {firstRun && (
            <input className="field" placeholder="Alias pubblico" value={alias}
              onChange={(e) => setAlias(e.target.value)} autoFocus aria-label="Alias pubblico" />
          )}
          <input className="field" type="password" placeholder="Password locale" value={password}
            onChange={(e) => setPassword(e.target.value)} autoFocus={!firstRun} aria-label="Password locale"
            maxLength={2048} required={firstRun} aria-describedby="password-help"
            autoComplete={firstRun ? 'new-password' : 'current-password'} />

          {error && (
            <div className="error-box" role="alert">
              <Warning size={16} />
              <div>
                {error.message}
                {error.actions.length > 0 && (
                  <ol className="error-actions">
                    {error.actions.map((action) => <li key={action}>{action}</li>)}
                  </ol>
                )}
              </div>
            </div>
          )}

          <button className="btn btn-accent" type="submit" disabled={busy || (firstRun && (!password || !alias.trim()))}>
            {busy
              ? <><span className="spinner sm" /> {firstRun ? 'Creazione…' : 'Sblocco…'}</>
              : firstRun ? 'Crea identità' : 'Sblocca'}
          </button>
        </form>

        <div className="claim">
          <Lock size={18} />
          <span>
            La cifratura end-to-end riguarda il trasporto, non la cronologia salvata localmente.
            La <b>forward secrecy</b> del protocollo non rende illeggibili le copie locali dei messaggi.
            I relay vedono parte dei metadati di trasporto; questa demo non garantisce anonimato.
          </span>
        </div>
      </div>
    </div>
  );
}

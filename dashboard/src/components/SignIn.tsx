import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import { SIGNED_OUT_EVENT, api, type Session } from '../api';
import { Backdrop } from './Backdrop';
import { LogoMark } from './Logo';
import { useLayout } from './ui';

const FAILED = 'Sign-in did not finish. Try again, and check the dashboard server if it keeps failing.';
const REASONS: Record<string, string> = {
  'no-access': 'That GitHub account has no access to a repository this dashboard covers. Ask an owner for repository access, or sign in with another account.',
  cancelled: 'Sign-in was cancelled on GitHub.',
  expired: 'That sign-in link expired. Start again.',
  failed: FAILED
};

interface Viewer { login: string; signOut: () => void }
const ViewerContext = createContext<Viewer | null>(null);

/** The signed-in GitHub user, or null when the dashboard runs without sign-in. */
export const useViewer = () => useContext(ViewerContext);

/** Reads `?signin=<reason>` once and takes it out of the address bar. */
function takeReason(): string | null {
  const url = new URL(location.href);
  const reason = url.searchParams.get('signin');
  if (reason === null) return null;
  url.searchParams.delete('signin');
  history.replaceState(null, '', url.pathname + url.search + url.hash);
  return REASONS[reason] ?? FAILED;
}
const firstReason = takeReason();

/**
 * Holds the app back until the server says who is looking. The server enforces access; this only
 * decides which screen to draw.
 */
export function AuthGate({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [problem, setProblem] = useState<string | null>(firstReason);
  const phone = useLayout() === 'phone';

  useEffect(() => {
    const ctl = new AbortController();
    api.session(ctl.signal).then(setSession, () => {
      // an unreachable server or database is reported by the app itself, which has the words for it
      if (!ctl.signal.aborted) setSession({ required: false, user: null });
    });
    const onSignedOut = () => {
      setSession({ required: true, user: null });
      setProblem('Your session ended. Sign in again to continue.');
    };
    addEventListener(SIGNED_OUT_EVENT, onSignedOut);
    return () => { ctl.abort(); removeEventListener(SIGNED_OUT_EVENT, onSignedOut); };
  }, []);

  if (!session) return null;

  if (session.required && !session.user) {
    return (
      <>
        {!phone && <Backdrop />}
        <main className="signin">
          <section className="signin-card" aria-labelledby="signin-title">
            <span className="signin-brand"><LogoMark size={24} />autosp</span>
            <h1 id="signin-title">Sign in to see the findings</h1>
            <p className="secondary">You need access to a repository where this project&rsquo;s AUTOSP GitHub App is installed.</p>
            {problem && <p className="signin-problem" role="alert">{problem}</p>}
            <a className="button is-primary tap" href="/auth/login">Sign in with GitHub</a>
            <p className="meta-text">The dashboard only reads. It keeps your GitHub username for one hour and no GitHub token.</p>
          </section>
        </main>
      </>
    );
  }

  const viewer: Viewer | null = session.user && {
    login: session.user.login,
    signOut: () => {
      api.signOut().then(
        () => { setProblem(null); setSession({ required: true, user: null }); },
        () => location.reload()
      );
    }
  };
  return <ViewerContext.Provider value={viewer}>{children}</ViewerContext.Provider>;
}

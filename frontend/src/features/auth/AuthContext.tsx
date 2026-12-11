import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";

import {
  devAutoLogin,
  loginAccount,
  logoutAccount,
  refreshAuthSession,
  registerAccount,
  setDefaultWorkspace as apiSetDefaultWorkspace,
  type AuthSessionResponse,
  type UserProfile,
} from "@/lib/api/auth";
import { registerAuthHandlers } from "@/lib/api/client";
import { fetchWorkspaces, type Workspace, type WorkspaceRole } from "@/lib/api/workspaces";

const ACTIVE_WORKSPACE_STORAGE_KEY = "aegisgraph_active_workspace_id";
const MANUAL_LOGOUT_STORAGE_KEY = "aegisgraph_manual_logout";

export interface AuthContextValue {
  user: UserProfile | null;
  accessToken: string | null;
  workspaces: Workspace[];
  activeWorkspace: Workspace | null;
  activeRole: WorkspaceRole | null;
  isInitializing: boolean;
  login: (payload: { email: string; password: string }) => Promise<void>;
  register: (payload: {
    email: string;
    full_name: string;
    password: string;
    workspace_name?: string;
  }) => Promise<void>;
  logout: () => Promise<void>;
  refreshWorkspaces: (preferredWorkspaceId?: string) => Promise<Workspace[]>;
  selectWorkspace: (workspaceId: string) => void;
  makeDefaultWorkspace: (workspaceId: string) => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function chooseActiveWorkspace(
  list: Workspace[],
  user: UserProfile | null,
  preferredId?: string | null,
): Workspace | null {
  const activeOnly = list.filter((w) => !w.is_archived);
  const candidates = activeOnly.length > 0 ? activeOnly : list;
  if (candidates.length === 0) return null;

  const stored = sessionStorage.getItem(ACTIVE_WORKSPACE_STORAGE_KEY);
  const targetIds = [preferredId, stored, user?.default_workspace_id].filter(
    (v): v is string => Boolean(v),
  );
  for (const id of targetIds) {
    const match = candidates.find((w) => w.id === id);
    if (match) return match;
  }
  return candidates[0];
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [accessToken, setAccessToken] = useState<string | null>(null);
  const [workspaces, setWorkspaces] = useState<Workspace[]>([]);
  const [activeWorkspaceId, setActiveWorkspaceId] = useState<string | null>(null);
  const [isInitializing, setIsInitializing] = useState(true);

  const tokenRef = useRef<string | null>(null);
  const inflightRefreshRef = useRef<Promise<string | null> | null>(null);

  const applyToken = useCallback((token: string | null) => {
    tokenRef.current = token;
    setAccessToken(token);
  }, []);

  const loadWorkspaces = useCallback(
    async (currentUser: UserProfile, preferredId?: string | null): Promise<Workspace[]> => {
      const list = await fetchWorkspaces(true);
      setWorkspaces(list);
      const chosen = chooseActiveWorkspace(list, currentUser, preferredId);
      setActiveWorkspaceId(chosen?.id ?? null);
      if (chosen) {
        sessionStorage.setItem(ACTIVE_WORKSPACE_STORAGE_KEY, chosen.id);
      } else {
        sessionStorage.removeItem(ACTIVE_WORKSPACE_STORAGE_KEY);
      }
      return list;
    },
    [],
  );

  const applySession = useCallback(
    async (session: AuthSessionResponse) => {
      applyToken(session.access_token);
      setUser(session.user);
      await loadWorkspaces(session.user, session.user.default_workspace_id);
    },
    [applyToken, loadWorkspaces],
  );

  const refreshAccessToken = useCallback(async (): Promise<string | null> => {
    if (inflightRefreshRef.current) {
      return inflightRefreshRef.current;
    }

    const promise = (async () => {
      try {
        const session = await refreshAuthSession();
        applyToken(session.access_token);
        setUser(session.user);
        return session.access_token;
      } catch {
        applyToken(null);
        setUser(null);
        setWorkspaces([]);
        setActiveWorkspaceId(null);
        return null;
      } finally {
        inflightRefreshRef.current = null;
      }
    })();

    inflightRefreshRef.current = promise;
    return promise;
  }, [applyToken]);

  useEffect(() => {
    registerAuthHandlers({
      getAccessToken: () => tokenRef.current,
      refreshAccessToken,
    });
  }, [refreshAccessToken]);

  useEffect(() => {
    let mounted = true;
    (async () => {
      try {
        const session = await refreshAuthSession();
        if (!mounted) return;
        await applySession(session);
      } catch {
        if (!mounted) return;
        const manuallyLoggedOut = sessionStorage.getItem(MANUAL_LOGOUT_STORAGE_KEY) === "1";
        if (!manuallyLoggedOut) {
          try {
            const devSession = await devAutoLogin();
            if (!mounted) return;
            await applySession(devSession);
            return;
          } catch {
            // Disabled in production/staging or when DEV_AUTO_LOGIN_ENABLED=false
          }
        }
        if (!mounted) return;
        applyToken(null);
        setUser(null);
        setWorkspaces([]);
        setActiveWorkspaceId(null);
      } finally {
        if (mounted) {
          setIsInitializing(false);
        }
      }
    })();
    return () => {
      mounted = false;
    };
  }, [applySession, applyToken]);

  const login = useCallback(
    async (payload: { email: string; password: string }) => {
      sessionStorage.removeItem(MANUAL_LOGOUT_STORAGE_KEY);
      const session = await loginAccount(payload);
      await applySession(session);
    },
    [applySession],
  );

  const register = useCallback(
    async (payload: {
      email: string;
      full_name: string;
      password: string;
      workspace_name?: string;
    }) => {
      sessionStorage.removeItem(MANUAL_LOGOUT_STORAGE_KEY);
      const session = await registerAccount(payload);
      await applySession(session);
    },
    [applySession],
  );

  const logout = useCallback(async () => {
    sessionStorage.setItem(MANUAL_LOGOUT_STORAGE_KEY, "1");
    try {
      await logoutAccount();
    } finally {
      applyToken(null);
      setUser(null);
      setWorkspaces([]);
      setActiveWorkspaceId(null);
      sessionStorage.removeItem(ACTIVE_WORKSPACE_STORAGE_KEY);
    }
  }, [applyToken]);

  const refreshWorkspaces = useCallback(
    async (preferredWorkspaceId?: string) => {
      if (!user) return [];
      return loadWorkspaces(user, preferredWorkspaceId ?? activeWorkspaceId);
    },
    [activeWorkspaceId, loadWorkspaces, user],
  );

  const selectWorkspace = useCallback((workspaceId: string) => {
    setActiveWorkspaceId(workspaceId);
    sessionStorage.setItem(ACTIVE_WORKSPACE_STORAGE_KEY, workspaceId);
  }, []);

  const makeDefaultWorkspace = useCallback(
    async (workspaceId: string) => {
      const updatedUser = await apiSetDefaultWorkspace(workspaceId);
      setUser(updatedUser);
      await loadWorkspaces(updatedUser, workspaceId);
    },
    [loadWorkspaces],
  );

  const activeWorkspace = useMemo(
    () => workspaces.find((w) => w.id === activeWorkspaceId) ?? null,
    [activeWorkspaceId, workspaces],
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      accessToken,
      workspaces,
      activeWorkspace,
      activeRole: activeWorkspace?.my_role ?? null,
      isInitializing,
      login,
      register,
      logout,
      refreshWorkspaces,
      selectWorkspace,
      makeDefaultWorkspace,
    }),
    [
      accessToken,
      activeWorkspace,
      isInitializing,
      login,
      logout,
      makeDefaultWorkspace,
      refreshWorkspaces,
      register,
      selectWorkspace,
      user,
      workspaces,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used within an AuthProvider.");
  }
  return ctx;
}

import {
  createContext,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api, refreshSession, setToken } from "./api";
import type { User } from "./types";
type Auth = {
  user: User | null;
  loading: boolean;
  accept: (data: { access_token: string; user: User }) => void;
  logout: () => Promise<void>;
  clear: () => void;
  reload: () => Promise<void>;
};
const Context = createContext<Auth | null>(null);
export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const client = useQueryClient();
  useEffect(() => {
    let active = true;
    (async () => {
      if (await refreshSession()) {
        try {
          const me = await api<User>("/auth/me");
          if (active) setUser(me);
        } catch {
          setToken(null);
        }
      }
      if (active) setLoading(false);
    })();
    return () => {
      active = false;
    };
  }, []);
  function clear() {
    setToken(null);
    setUser(null);
    client.clear();
  }
  return (
    <Context.Provider
      value={{
        user,
        loading,
        accept(data) {
          client.clear();
          setToken(data.access_token);
          setUser(data.user);
        },
        async logout() {
          await api("/auth/logout", { method: "POST" });
          clear();
        },
        clear,
        async reload() {
          setUser(await api<User>("/auth/me"));
        },
      }}
    >
      {children}
    </Context.Provider>
  );
}
export function useAuth() {
  const value = useContext(Context);
  if (!value) throw new Error("Auth provider missing");
  return value;
}

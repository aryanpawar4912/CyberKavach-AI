import React, { createContext, useContext, useState, useEffect } from 'react';
import { authService } from '../services/authService';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (authService.isAuthenticated()) {
      authService.getMe()
        .then(setUser)
        .catch(() => {
          localStorage.removeItem('ck_access_token');
          localStorage.removeItem('ck_refresh_token');
          setUser(null);
        })
        .finally(() => setLoading(false));
    } else {
      setLoading(false);
    }
  }, []);

  const login = async (username, password) => {
    const u = await authService.login(username, password);
    setUser(u);
    return u;
  };

  const register = async (userData) => {
    const u = await authService.register(userData);
    setUser(u);
    return u;
  };

  const logout = async () => {
    await authService.logout();
    setUser(null);
  };

  const role = user?.role || 'standard_user';
  const isAdmin = role === 'administrator';
  const isInvestigator = role === 'investigator' || role === 'security_analyst';
  const isStandardUser = role === 'standard_user';

  return (
    <AuthContext.Provider
      value={{
        user,
        role,
        isAdmin,
        isInvestigator,
        isStandardUser,
        loading,
        login,
        register,
        logout,
        isAuthenticated: !!user,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export const useAuth = () => useContext(AuthContext);

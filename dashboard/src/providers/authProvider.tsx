import { createContext, PropsWithChildren, useContext, useState, useEffect } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import axios from 'axios';
import { env } from '@/config/env';
import type { ApiError } from '@/config/axios';

type LoginProviderProps = {
  username: string;
  password: string;
};

type SignUpProviderProps = LoginProviderProps & { secretKey: string };

interface AuthContextType {
  token: string | null;
  login: ({ username, password }: LoginProviderProps) => Promise<void>;
  signUp: ({ username, password, secretKey }: SignUpProviderProps) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextType | null>(null);

export const AuthProvider = ({ children }: PropsWithChildren) => {
  const queryClient = useQueryClient();
  const [token, setToken] = useState<string | null>(() => {
    return localStorage.getItem('token');
  });

  useEffect(() => {
    if (token) {
      localStorage.setItem('token', token);
    } else {
      localStorage.removeItem('token');
    }
  }, [token]);

  const login = async ({ username, password }: LoginProviderProps): Promise<void> => {
    try {
      const response = await axios.post(
        `${env.API_URL}/login`,
        {
          username,
          password,
        },
        {
          headers: {
            'Content-Type': 'application/json',
          },
        }
      );
      // Sign-in does not reload the page, and whoami is cached for good: drop what the previous
      // account loaded. Here, not on logout, so no mounted query refetches without a token.
      queryClient.clear();
      setToken(response.data.token);
    } catch (e) {
      const error = e as ApiError;
      throw error?.response?.data?.error;
    }
  };

  const signUp = async ({ username, password, secretKey }: SignUpProviderProps) => {
    try {
      const response = await axios.post(
        `${env.API_URL}/signup`,
        {
          username,
          password,
          api_key: secretKey,
        },
        {
          headers: {
            'Content-Type': 'application/json',
          },
        }
      );
      console.log('Success:', response.data);
    } catch (e) {
      const error = e as ApiError;
      throw error?.response?.data?.error;
    }
  };

  const logout = () => {
    setToken(null);
  };

  return (
    <AuthContext.Provider value={{ token, login, logout, signUp }}>
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextType {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}

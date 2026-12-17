import { useEffect } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import Layout from "@/components/Layout";
import { app } from "@/apps";
import { AuthProvider, useAuth } from "@/contexts/AuthContext";
import Initialize from "@/pages/Initialize";
import Login from "@/pages/Login";
import Profile from "@/pages/Profile";
import { forgetReturnPath, returnPath } from "@/utils/returnPath";

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/initialize" element={<Initialize />} />
      <Route
        path="*"
        element={
          <AuthProvider>
            <Layout>
              <Pages />
            </Layout>
          </AuthProvider>
        }
      />
    </Routes>
  );
}

const pages = app.pages;

function Pages() {
  const auth = useAuth();

  return (
    <Routes>
      {pages
        .filter(({ permission }) => auth.can(permission))
        .map(({ path, element }) => (
          <Route key={path} path={path} element={element} />
        ))}
      <Route path="/profile" element={<Profile />} />
      <Route path="*" element={<Home />} />
    </Routes>
  );
}

function Home() {
  const auth = useAuth();
  const { pathname } = useLocation();
  const home =
    pages.find(({ permission }) => auth.can(permission))?.path ?? "/profile";
  const target = (pathname === "/" && returnPath()) || home;

  useEffect(() => forgetReturnPath(), []);

  return <Navigate to={target} replace />;
}

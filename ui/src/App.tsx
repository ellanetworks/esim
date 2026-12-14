import { useEffect, type ReactElement } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import Layout from "@/components/Layout";
import AuditLogs from "@/pages/AuditLogs";
import { AuthProvider, useAuth, type Permission } from "@/contexts/AuthContext";
import Dashboard from "@/pages/Dashboard";
import ES2PlusClientDetail from "@/pages/ES2PlusClientDetail";
import ES2PlusClients from "@/pages/ES2PlusClients";
import Initialize from "@/pages/Initialize";
import Login from "@/pages/Login";
import EsimProfileDetail from "@/pages/EsimProfileDetail";
import EsimProfiles from "@/pages/EsimProfiles";
import Profile from "@/pages/Profile";
import ProfileTypeDetail from "@/pages/ProfileTypeDetail";
import ProfileTypes from "@/pages/ProfileTypes";
import SingleSignOn from "@/pages/SingleSignOn";
import UserDetail from "@/pages/UserDetail";
import Users from "@/pages/Users";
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

const pages: { path: string; element: ReactElement; permission: Permission }[] =
  [
    { path: "/dashboard", element: <Dashboard />, permission: "profile:read" },
    { path: "/users", element: <Users />, permission: "user:admin" },
    {
      path: "/single-sign-on",
      element: <SingleSignOn />,
      permission: "oidc:read",
    },
    {
      path: "/users/:email",
      element: <UserDetail />,
      permission: "user:admin",
    },
    {
      path: "/es2plus-clients",
      element: <ES2PlusClients />,
      permission: "es2plus_client:read",
    },
    {
      path: "/es2plus-clients/:name",
      element: <ES2PlusClientDetail />,
      permission: "es2plus_client:read",
    },
    {
      path: "/audit-logs",
      element: <AuditLogs />,
      permission: "audit_logs:list",
    },
    {
      path: "/profile-types",
      element: <ProfileTypes />,
      permission: "profile_type:read",
    },
    {
      path: "/profile-types/:name",
      element: <ProfileTypeDetail />,
      permission: "profile_type:read",
    },
    {
      path: "/profiles",
      element: <EsimProfiles />,
      permission: "profile:read",
    },
    {
      path: "/profiles/:iccid",
      element: <EsimProfileDetail />,
      permission: "profile:read",
    },
  ];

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

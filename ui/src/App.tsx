import type { ReactElement } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import Layout from "@/components/Layout";
import AuditLogs from "@/pages/AuditLogs";
import { AuthProvider, useAuth, type Permission } from "@/contexts/AuthContext";
import Dashboard from "@/pages/Dashboard";
import Initialize from "@/pages/Initialize";
import Login from "@/pages/Login";
import EsimProfileDetail from "@/pages/EsimProfileDetail";
import EsimProfiles from "@/pages/EsimProfiles";
import Profile from "@/pages/Profile";
import ProfileTypeDetail from "@/pages/ProfileTypeDetail";
import ProfileTypes from "@/pages/ProfileTypes";
import UserDetail from "@/pages/UserDetail";
import Users from "@/pages/Users";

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
    { path: "/dashboard", element: <Dashboard />, permission: "user:self" },
    { path: "/users", element: <Users />, permission: "user:admin" },
    {
      path: "/users/:email",
      element: <UserDetail />,
      permission: "user:admin",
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
      <Route path="*" element={<Navigate to="/dashboard" replace />} />
    </Routes>
  );
}

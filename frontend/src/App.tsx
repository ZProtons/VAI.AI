import { Link, Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import Dashboard from "./pages/Dashboard";
import NewScan from "./pages/NewScan";
import ScanDetail from "./pages/ScanDetail";

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="new" element={<NewScan />} />
        <Route path="scan/:id" element={<ScanDetail />} />
        <Route
          path="*"
          element={
            <div className="text-center py-20">
              <p className="text-slate-500">Not found.</p>
              <Link to="/" className="text-cyan-400 hover:underline">
                Back to dashboard
              </Link>
            </div>
          }
        />
      </Route>
    </Routes>
  );
}

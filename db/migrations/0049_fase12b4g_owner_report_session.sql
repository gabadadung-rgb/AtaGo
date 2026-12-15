-- Fase 12B-4 gamma 1a (ADR-0170, E-249): batas sesi Owner untuk laporan Owner.
-- atago_owner_reader hanya boleh membaca setelah sesi Jalur B OWNER terverifikasi;
-- current_tenant() saja menerima sesi aktif apa pun (termasuk sesi kasir).
GRANT EXECUTE ON FUNCTION atago.current_lane_b_session() TO atago_owner_reader;

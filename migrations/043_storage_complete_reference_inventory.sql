-- Fresh installs encounter 031 before later reference tables exist. Finalize the exact inventory after 042.
SELECT public.ekg_storage_install_reference_gates();

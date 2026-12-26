# Reglas → pruebas

Cada regla del dominio de AIOS y las pruebas que la fijan (`archivo::función`). Ésta es la compuerta real
del CI; la cobertura sólo se reporta. Las reglas de organización usan los datos ficticios de Acme Corp
(ver [ADR 0003](adr/0003-reglas-de-organizacion-como-datos-de-ejemplo.md)).

## Security gate

| # | Regla | Pruebas |
|---|---|---|
| S1 | Cada uno de los 123 detectores dispara con un caso positivo y no con uno negativo | `tests/test_detectores_golden.py::test_positivo_dispara_y_negativo_no` (55 reglas del oráculo) · resto en `tests/test_security_gate.py` |
| S2 | Ningún detector existe sin prueba (compuerta) | `tests/test_detectores_golden.py::test_todo_detector_tiene_al_menos_una_prueba` |
| S3 | Paridad del corpus contra el oráculo escrito a mano, con cifras control y control negativo | `tests/test_detectores_golden.py::test_corpus_completo_cuadra_con_el_oraculo` · `tests/test_detectores_golden.py::test_control_negativo_la_comparacion_detecta_un_positivo_faltante` · `tests/test_detectores_golden.py::test_oraculo_sin_duplicados_ni_reglas_inexistentes` |
| S4 | Un hallazgo dentro de un comentario se descarta | `tests/test_security_gate.py::test_flask_debug_does_not_fire_on_comment` |
| S5 | Los anclajes multilínea no cruzan a la línea anterior (el hallazgo no se pierde ni cambia de línea) | `tests/test_security_gate.py::test_multiline_anchor_does_not_cross_previous_line` |
| S6 | Cada regex corre con tiempo máximo configurable | `tests/test_security_gate.py::test_safe_finditer_normal_match` · `tests/test_security_gate.py::test_safe_finditer_unix_signal_handler_restored` · `tests/test_security_gate.py::test_safe_finditer_timeout_constant_overridable` |
| S7 | Una supresión aplica por regla + archivo + línea (0 = cualquier línea), con respaldo por CWE | `tests/test_suppressions.py::test_suppression_matches_exact` · `tests/test_suppressions.py::test_suppression_line_zero_is_wildcard` · `tests/test_suppressions.py::test_matches_falls_back_to_cwe_when_rule_id_is_cwe_form` · `tests/test_suppressions.py::test_matches_cwe_fallback_does_not_match_when_cwe_differs` |
| S8 | Una supresión vencida deja de aplicar | `tests/test_suppressions.py::test_is_expired_past_date` · `tests/test_suppressions.py::test_apply_suppressions_ignores_expired` |
| S9 | Una supresión con ruta desde la raíz aplica a un escaneo de subdirectorio, sin falsos cruces | `tests/test_suppressions.py::test_paths_match_helper_scope_reduced` · `tests/test_suppressions.py::test_paths_match_helper_separator_aware` · `tests/test_suppressions.py::test_e2e_suppression_matches_with_scope_reduced_finding` |
| S10 | El gate y `aios iterate` respetan las mismas supresiones | `tests/test_suppressions.py::test_security_gate_respects_suppressions` · `tests/test_iterative_scanner_suppressions.py` |
| S11 | Los literales prohibidos se cuentan pero nunca se devuelven por MCP | `tests/test_mcp_server.py::test_forbidden_literals_suggest_does_not_leak` |
| S12 | El informe señala una clave escrita en el código sin repetirla | `tests/test_flow.py::test_the_report_does_not_repeat_the_key` |

## El motor de Python

| # | Regla | Pruebas |
|---|---|---|
| F1 | Cada destino peligroso tiene dos programas gemelos: en uno se entra y en el otro no | `tests/test_flow.py::test_one_twin_can_be_attacked_and_the_other_cannot` |
| F2 | Todo ataque dice qué mandar y qué recibe el destino | `tests/test_flow.py::test_every_attack_says_what_to_send_and_what_comes_out` |
| F3 | Lo que dice se cumple cuando el programa se ejecuta: programas al azar contra SQLite, `sh`, el disco y Python | `tests/test_flow.py::test_what_it_says_happens_when_the_programs_are_run` |
| F4 | El juez sí se da cuenta de una receta que no hace nada y de una falla que nadie contó | `tests/test_flow.py::test_the_judge_notices_a_recipe_that_does_nothing` · `tests/test_flow.py::test_the_judge_notices_a_flaw_nobody_told` |
| F5 | Revisar un programa no lo ejecuta | `tests/test_flow.py::test_looking_at_a_program_does_not_run_it` |
| F6 | El dato se sigue de un archivo a otro | `tests/test_flow.py::test_the_data_is_followed_from_one_file_to_another` |
| F7 | Lo que resistió se cuenta; lo que no se pudo leer se dice una vez | `tests/test_flow.py::test_what_resists_is_counted_and_not_forgotten` · `tests/test_flow.py::test_a_file_that_cannot_be_read_is_told_once` |
| F8 | Un ORM que manda el valor aparte no se reporta; el mismo ORM con el texto pegado, sí | `tests/test_flow.py::test_an_orm_that_sends_the_value_apart_is_not_reported` · `tests/test_flow.py::test_the_same_orm_when_the_text_is_pasted` |
| F9 | Una redirección es falla si el navegador termina en otro sitio, no si la dirección se ve rara | `tests/test_flow.py::test_a_check_that_lets_the_visitor_out` · `tests/test_flow.py::test_a_redirect_that_stays_home` · `tests/test_flow.py::test_a_check_of_the_server_is_tried_and_not_just_left_unreached` |
| F10 | Si el ataque depende de una función que no se conoce, se dice qué se supone | `tests/test_flow.py::test_it_says_what_the_attack_takes_for_granted` |
| F11 | Un filtro LDAP bien escapado no es falla | `tests/test_flow.py::test_an_escaped_filter_keeps_its_shape` |
| F12 | Cada mal hábito se distingue de su gemelo correcto, y ninguna regla del motor se queda sin prueba | `tests/test_flow.py::test_a_habit_is_told_from_its_good_twin` · `tests/test_flow.py::test_no_rule_goes_without_a_test` |
| F13 | Secretos adivinables, sesión que confía en lo que le dijeron y cookie sin cifrar | `tests/test_flow.py::test_secrets_that_can_be_guessed` · `tests/test_flow.py::test_a_session_that_trusts_what_it_was_told` · `tests/test_flow.py::test_a_cookie_that_also_travels_in_the_open` |
| F14 | Quitar unas palabras no basta: se prueba con las que quedan | `tests/test_flow.py::test_a_filter_of_words_is_walked_around` |
| F15 | `startswith("/srv/menu")` también lo cumple la carpeta de al lado | `tests/test_flow.py::test_the_folder_next_door_starts_with_the_same_name` |
| F16 | Para que un programa se conecte a otro servidor hace falta la dirección completa | `tests/test_flow.py::test_a_connection_needs_the_whole_address` |
| F17 | De cada arreglo típico, lo que dice Dowser es lo que pasa al correrlo con Flask | job `demo` de `.github/workflows/ci.yml` (`demo/fixes.test.mjs`) |

## El comando `dowser`

| # | Regla | Pruebas |
|---|---|---|
| D1 | Dice por dónde entra, qué mandar, qué pasa y cómo se arregla | `tests/test_dowser_cli.py::test_it_says_where_it_enters_what_to_send_and_how_to_fix_it` |
| D2 | No poder revisar (código 2) no se confunde con estar limpio (código 0) | `tests/test_dowser_cli.py::test_what_could_not_be_reviewed_is_not_a_yes` · `tests/test_dowser_cli.py::test_nothing_to_fix` |
| D3 | Archivo demasiado grande, ilegible o en el que una regla tarda demasiado: se dice | `tests/test_dowser_cli.py::test_a_file_too_big_or_that_cannot_be_read_is_said` · `tests/test_dowser_cli.py::test_a_rule_that_takes_forever_is_cut_and_said` |
| D4 | Con `--staged` se revisa lo que se va a guardar, no lo que hay en el disco | `tests/test_dowser_cli.py::test_it_reviews_what_was_added_and_not_what_is_on_disk` · `tests/test_dowser_cli.py::test_the_data_reaches_a_file_that_did_not_change` · `tests/test_dowser_cli.py::test_a_file_that_was_renamed_and_edited` |
| D5 | El gancho detiene un commit de verdad | `tests/test_dowser_cli.py::test_the_hook_stops_a_real_commit` |
| D6 | Una excepción aprobada se menciona siempre | `tests/test_dowser_cli.py::test_an_exception_someone_approved_is_said_out_loud` |
| D7 | Un acceso directo que sale del proyecto no se sigue; lo generado se salta y se dice | `tests/test_dowser_cli.py::test_a_link_out_of_the_project_is_not_followed` · `tests/test_dowser_cli.py::test_generated_folders_are_skipped_and_own_code_is_not` |
| D8 | En inglés dice lo mismo, y a ninguna regla ni frase le falta su par | `tests/test_dowser_english.py::test_the_same_result_in_both_languages` · `tests/test_dowser_english.py::test_every_rule_has_its_pair_and_none_is_left_over` · `tests/test_dowser_english.py::test_every_phrase_has_its_pair_and_none_is_left_over` |
| D9 | El ejemplo del README dice, letra por letra, lo que dice el comando | `tests/test_docs.py::test_the_example_in_the_readme_is_what_it_really_says` |

## Lo que sólo autoriza la persona

| # | Regla | Pruebas |
|---|---|---|
| P1 | El proyecto revisado no puede mandar código a ningún lado; con permiso va a donde dijo la persona | `tests/test_boundaries.py::test_a_project_cannot_send_the_code_anywhere` · `tests/test_boundaries.py::test_with_permission_it_goes_where_the_person_says` |
| P2 | El proyecto no puede subir el número de consultas ni escoger el script que se corre | `tests/test_boundaries.py::test_a_project_cannot_raise_the_number_of_calls` · `tests/test_boundaries.py::test_a_project_cannot_choose_the_script_that_runs` |
| P3 | Ninguna herramienta MCP sale de las carpetas permitidas, tampoco por un acceso directo | `tests/test_boundaries.py::test_every_tool_that_takes_a_folder_stays_inside` · `tests/test_boundaries.py::test_without_a_name_only_the_folder_where_it_started` · `tests/test_boundaries.py::test_starting_at_the_top_is_not_naming_a_project` |
| P4 | Un nombre no puede pasar por opción ni por ruta; la arena sólo ataca esta máquina o lo que se nombró | `tests/test_boundaries.py::test_a_name_cannot_pass_for_an_option_or_a_path` · `tests/test_boundaries.py::test_the_arena_only_attacks_this_machine` · `tests/test_boundaries.py::test_the_arena_also_attacks_what_the_person_named` |
| P5 | El reporte no ejecuta lo que escribió el proyecto | `tests/test_boundaries.py::test_the_report_does_not_run_what_the_project_wrote` |

## Clasificación antes del auto-fix

| # | Regla | Pruebas |
|---|---|---|
| C1 | Bug con `auto_fix_allowed` → se corrige solo | `tests/test_reglas_analisis.py::test_bug_with_auto_fix_allowed_is_auto_fixed` |
| C2 | Regla de negocio → se pausa para revisión con su mensaje y la evidencia requerida | `tests/test_reglas_analisis.py::test_business_rule_pauses_for_review_with_its_message` |
| C3 | Varias coincidencias: gana bug > regla de negocio > migración > dudoso; las demás se conservan | `tests/test_reglas_analisis.py::test_multi_match_ranks_bug_over_migration_and_keeps_the_rest` |
| C4 | Sin coincidencia → valor por omisión seguro de la ontología; sin ontología → compatibilidad (auto-fix) | `tests/test_reglas_analisis.py::test_no_match_falls_back_to_safe_default` · `tests/test_reglas_analisis.py::test_missing_ontology_keeps_backwards_compatible_auto_fix` · `tests/test_reglas_analisis.py::test_skip_pattern_by_path` |
| C5 | La última decisión humana gana; rechazado bloquea, aprobado sale, desconocido queda pendiente | `tests/test_reglas_analisis.py::test_decisions_split_findings_and_the_latest_one_wins` · `tests/test_reglas_analisis.py::test_unknown_action_is_treated_as_pending` · `tests/test_reglas_analisis.py::test_finding_id_is_deterministic_and_location_sensitive` |

## Analizadores de apoyo

| # | Regla | Pruebas |
|---|---|---|
| A1 | Misma credencial en archivo de QA/test y de producción → CRITICAL; sin ambiente en el nombre → HIGH; el valor nunca se imprime | `tests/test_reglas_analisis.py::test_same_credential_in_qa_and_prod_files_is_critical` · `tests/test_reglas_analisis.py::test_same_credential_without_environment_in_name_is_high` |
| A2 | Credenciales distintas o referencias a un almacén de secretos no son hallazgo | `tests/test_reglas_analisis.py::test_different_credentials_are_not_reported` · `tests/test_reglas_analisis.py::test_references_to_a_secret_store_are_not_credentials` |
| A3 | Destinatario externo: producción HIGH, pruebas INFO, sin pista MEDIUM; dominio corporativo y subdominios excluidos | `tests/test_reglas_analisis.py::test_external_recipient_severity_depends_on_environment` · `tests/test_reglas_analisis.py::test_corporate_and_subdomains_are_not_exfil` |
| A4 | PAN sólo con Luhn válido y redactado; localizador sólo con palabra clave cerca | `tests/test_reglas_analisis.py::test_runtime_data_detects` · `tests/test_reglas_analisis.py::test_runtime_data_ignores` · `tests/test_reglas_analisis.py::test_runtime_data_redacts_the_card_number` |
| A5 | Compuerta de cobertura: línea/rama bajo umbral falla; paquetes SOX exigen 100 % | `tests/test_coverage_gate.py::test_apply_gate_fails_on_low_line` · `tests/test_coverage_gate.py::test_apply_gate_fails_on_low_branch` · `tests/test_coverage_gate.py::test_apply_gate_sox_critical_fails_below_threshold` · `tests/test_coverage_gate.py::test_apply_gate_sox_critical_passes_when_100` |

## Gobierno

| # | Regla | Pruebas |
|---|---|---|
| G1 | T3 prohíbe datos personales: una app con PII declarada T3 se marca HIGH y se sugiere T2 | `tests/test_governance_tier_classifier.py::test_partners_hypothetical_t3_triggers_pii_mismatch` |
| G2 | T0/T1 no comparten cuenta | `tests/test_governance_tier_classifier.py::test_t0_t1_no_shared_account_detected_when_in_shared` |
| G3 | T0 exige activo-activo en dos regiones | `tests/test_governance_tier_classifier.py::test_payments_t0_detects_multiregion_missing` |
| G4 | El RTO del BIA de una T0 no supera el de `tiers.yaml` | `tests/test_governance_tier_classifier.py::test_t0_rto_bia_detector_triggers_for_payments` · `tests/test_governance_tier_classifier.py::test_rto_extracted_from_rationale_text` |
| G5 | Las apps `out_of_scope_*` salen del alcance pero siguen en el catálogo | `tests/test_governance_loader.py::test_supported_apps_excludes_out_of_scope_apps` · `tests/test_governance_loader.py::test_all_apps_includes_out_of_scope_for_history` |
| G6 | Rol IAM `acme-role-{app}-{admin\|dev\|readonly}`; prefijo reservado exento | `tests/test_governance_naming_checker.py::test_iam_role_naming_fails_for_non_compliant_suffix` · `tests/test_governance_naming_checker.py::test_iam_role_naming_flags_uppercase_variant` · `tests/test_governance_naming_checker.py::test_iam_role_naming_skips_reserved_service_prefix` |
| G7 | Alias KMS y secretos siguen la convención; alias de terceros no se juzgan | `tests/test_governance_naming_checker.py::test_cmk_naming_fails_for_unknown_scope` · `tests/test_governance_naming_checker.py::test_cmk_naming_ignores_third_party_aliases` · `tests/test_governance_naming_checker.py::test_secret_naming_fails_for_missing_app` · `tests/test_governance_naming_checker.py::test_secret_naming_fails_for_underscore` |
| G8 | Llave administrada por AWS (`alias/aws/*`) → CRITICAL | `tests/test_governance_naming_checker.py::test_kms_aws_managed_alias_flags_critical` · `tests/test_governance_naming_checker.py::test_kms_customer_managed_alias_passes` |
| G9 | Los ejemplos documentados en `naming.yaml` cumplen / no cumplen su propio patrón | `tests/test_governance_naming_checker.py::test_examples_in_naming_yaml_are_self_consistent` |
| G10 | Bitácora: 121 transiciones contra un oráculo; sólo draft/requested inician; terminales sin salida; el YAML documenta la misma máquina | `tests/test_governance_audit_trail.py::test_every_transition_matches_the_oracle` · `tests/test_governance_audit_trail.py::test_first_entry_only_draft_or_requested` · `tests/test_governance_audit_trail.py::test_terminal_states_have_no_exit` · `tests/test_governance_audit_trail.py::test_append_entry_rejects_invalid_transition` · `tests/test_governance_audit_trail.py::test_approvals_yaml_documents_the_same_state_machine` |
| G11 | La cadena SHA-256 detecta cualquier edición | `tests/test_governance_audit_trail.py::test_append_entry_chains_prev_hash` · `tests/test_governance_audit_trail.py::test_verify_chain_detects_tampering` |
| G12 | Atraso: 3/5/10 días → aviso/escalamiento/emergencia (el borde ya pertenece al nivel); terminales no cuentan | `tests/test_governance_audit_trail.py::test_slippage_severity_boundaries` · `tests/test_governance_audit_trail.py::test_detect_slippage_skips_terminal_states` |
| G13 | Escalamiento por severidad a los destinatarios de `approvals.yaml`; `--to` sólo acepta llaves conocidas | `tests/test_governance_escalation_engine.py::test_warn_routes_to_pmo` · `tests/test_governance_escalation_engine.py::test_escalate_routes_to_sponsor` · `tests/test_governance_escalation_engine.py::test_emergency_routes_to_steering_committee` · `tests/test_governance_escalation_engine.py::test_manual_to_overrides_severity_routing` · `tests/test_governance_escalation_engine.py::test_manual_to_invalid_raises` · `tests/test_governance_escalation_engine.py::test_no_slippage_returns_none` |
| G14 | Cada tipo de solicitud se genera para cada app en alcance; tipo desconocido se rechaza; la solicitud abre su entrada en la bitácora | `tests/test_governance_request_engine.py::test_every_request_type_renders_for_every_app` · `tests/test_governance_request_engine.py::test_generate_invalid_resource_type_raises` · `tests/test_governance_request_engine.py::test_generate_creates_audit_entry_with_chain` |
| G15 | Cuenta T2 compartida lista sólo sus apps; T0 dedicada | `tests/test_governance_request_engine.py::test_shared_account_lists_only_its_consolidated_apps` · `tests/test_governance_request_engine.py::test_for_aws_account_t0_marks_dedicated` |
| G16 | Portafolio de modernización y `tiers.yaml` describen las mismas apps con el mismo TIER | `tests/test_discovery_generate.py::test_portfolio_tiers_match_governance_assignments` |
| G17 | El catálogo sólo referencia repos y productos que existen | `tests/test_org_catalog.py::test_every_analog_and_product_in_mappings_exists` |

## Endurecimiento (entrada no confiable)

| # | Regla | Pruebas |
|---|---|---|
| E1 | La extensión invoca la CLI sin shell | `tests/test_kiro_integration.py::test_vscode_extension_never_runs_cli_through_a_shell` |
| E2 | XML con entidades se rechaza (cobertura) o cae al parser por regex (configuración) | `tests/test_endurecimiento.py::test_coverage_xml_with_entities_is_rejected` · `tests/test_endurecimiento.py::test_drift_config_with_entities_falls_back_to_regex` |
| E3 | Webhook y host de Ollama sólo http(s) | `tests/test_endurecimiento.py::test_slack_webhook_must_be_http` · `tests/test_endurecimiento.py::test_ollama_host_must_be_http` |
| E4 | Sólo se importan stacks de la lista blanca | `tests/test_endurecimiento.py::test_stack_checks_reject_unknown_stack_without_importing` · `tests/test_endurecimiento.py::test_stack_info_for_unknown_stack_is_inert` |
| E5 | El paquete instalado (wheel) trae sus reglas y plantillas y arranca fuera del árbol | `tests/test_empaquetado.py::test_package_data_covers_every_runtime_data_file` · `tests/test_empaquetado.py::test_governance_rules_and_templates_are_inside_the_package` · job `paquete` de `.github/workflows/ci.yml` (`herramientas/humo.sh`) |

## CLI (de punta a punta)

| # | Regla | Pruebas |
|---|---|---|
| L1 | Solicitud → firma válida → firma inválida rechazada (código 1) → consulta → escalamiento sin atraso (código 1): la bitácora queda con 2 entradas | `tests/test_e2e_cli.py::test_governance_request_audit_and_escalate_flow` |
| L2 | App desconocida: código 2 y no se escribe nada | `tests/test_e2e_cli.py::test_unknown_app_fails_with_nonzero_exit` |
| L3 | `aios release` es compuerta: con un hallazgo CRITICAL sale con 1 | `tests/test_e2e_cli.py::test_release_blocks_a_project_with_a_critical_finding` |
| L4 | `aios tier classify --explain` muestra los criterios | `tests/test_e2e_cli.py::test_tier_classify_explains_the_criteria` |

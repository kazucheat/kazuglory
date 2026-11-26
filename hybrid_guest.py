"""Single region-aware entrypoint for the BR guest menu."""
import midx_guest
import other_guest
import region_routes


def create_one_account(engine, index, total, cfg, custom_name=None, *, session_factory=None,
                       progress_print=None, stop_event=None):
    emit = progress_print if progress_print is not None else print
    try:
        region = region_routes.normalize_region(cfg.get('region') or cfg.get('country_code'))
    except (ValueError, TypeError, AttributeError):
        emit(f'  X [{index}/{total}] FAILED: invalid region', flush=True)
        return None
    target = midx_guest.create_one_account if region == 'IND' else other_guest.create_one_account
    return target(engine, index, total, cfg, custom_name, session_factory=session_factory,
                  progress_print=progress_print, stop_event=stop_event)

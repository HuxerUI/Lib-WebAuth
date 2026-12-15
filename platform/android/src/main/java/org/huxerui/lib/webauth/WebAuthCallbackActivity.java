package org.huxerui.lib.webauth;

import android.app.Activity;
import android.net.Uri;
import android.os.Bundle;

public final class WebAuthCallbackActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        final Uri data = getIntent() != null ? getIntent().getData() : null;
        if (data != null) {
            startActivity(WebAuthTrampolineActivity.createCallbackForwardIntent(this, data));
        }
        finish();
    }
}

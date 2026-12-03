package dev.claviger.android;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public final class CredentialSelectorActivity extends Activity {
    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        TextView title = new TextView(this);
        title.setText("Claviger Credential Manager fixture");
        setContentView(title);
    }
}

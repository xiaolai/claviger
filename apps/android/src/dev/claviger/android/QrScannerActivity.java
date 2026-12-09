package dev.claviger.android;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.ImageFormat;
import android.graphics.SurfaceTexture;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.media.Image;
import android.media.ImageReader;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.view.Gravity;
import android.view.Surface;
import android.view.TextureView;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * On-device, zero-GMS QR OTP scanner using Android Camera2 + ZXing core
 * (com.google.zxing:core when vendored in android/libs/) with gallery image picker fallback.
 */
public final class QrScannerActivity extends Activity {
    public static final String EXTRA_OTP_URI = "dev.claviger.android.EXTRA_OTP_URI";
    private static final int REQUEST_CAMERA_PERMISSION = 9001;
    private static final int REQUEST_PICK_IMAGE = 9002;

    private TextureView previewView;
    private TextView statusText;
    private HandlerThread cameraThread;
    private Handler cameraHandler;
    private CameraDevice cameraDevice;
    private CameraCaptureSession captureSession;
    private ImageReader imageReader;
    private final AtomicBoolean delivered = new AtomicBoolean(false);

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        setTheme(android.R.style.Theme_DeviceDefault_DayNight);
        super.onCreate(savedInstanceState);

        int minTouchTarget = (int)(48 * getResources().getDisplayMetrics().density);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);

        FrameLayout previewContainer = new FrameLayout(this);
        previewView = new TextureView(this);
        previewContainer.addView(previewView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        statusText = new TextView(this);
        statusText.setText("Point camera at an authenticator QR code");
        statusText.setPadding(32, 24, 32, 24);
        statusText.setGravity(Gravity.CENTER);

        LinearLayout controls = new LinearLayout(this);
        controls.setOrientation(LinearLayout.HORIZONTAL);
        controls.setGravity(Gravity.CENTER);
        controls.setPadding(24, 16, 24, 24);

        Button pickImage = new Button(this);
        pickImage.setText("Import QR image");
        pickImage.setAllCaps(false);
        pickImage.setMinHeight(minTouchTarget);
        pickImage.setOnClickListener(v -> launchImagePicker());
        controls.addView(pickImage);

        Button cancel = new Button(this);
        cancel.setText("Cancel");
        cancel.setAllCaps(false);
        cancel.setMinHeight(minTouchTarget);
        cancel.setOnClickListener(v -> {
            setResult(RESULT_CANCELED);
            finish();
        });
        controls.addView(cancel);

        root.addView(previewContainer, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        root.addView(statusText);
        root.addView(controls);
        setContentView(root);

        previewView.setSurfaceTextureListener(new TextureView.SurfaceTextureListener() {
            @Override
            public void onSurfaceTextureAvailable(SurfaceTexture surface, int width, int height) {
                ensureCameraPermissionAndStart();
            }
            @Override public void onSurfaceTextureSizeChanged(SurfaceTexture surface, int width, int height) {}
            @Override public boolean onSurfaceTextureDestroyed(SurfaceTexture surface) {
                closeCamera();
                return true;
            }
            @Override public void onSurfaceTextureUpdated(SurfaceTexture surface) {}
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        startCameraThread();
        if (previewView.isAvailable()) {
            ensureCameraPermissionAndStart();
        }
    }

    @Override
    protected void onPause() {
        closeCamera();
        stopCameraThread();
        super.onPause();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        if (requestCode == REQUEST_CAMERA_PERMISSION) {
            if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                openRearCamera();
            } else {
                statusText.setText("Camera permission denied. Use 'Import QR image' instead.");
            }
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQUEST_PICK_IMAGE && resultCode == RESULT_OK && data != null) {
            Uri uri = data.getData();
            if (uri != null) decodeFromImageUri(uri);
        }
    }

    private void launchImagePicker() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("image/*");
        startActivityForResult(intent, REQUEST_PICK_IMAGE);
    }

    private void ensureCameraPermissionAndStart() {
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            openRearCamera();
        } else {
            requestPermissions(new String[]{Manifest.permission.CAMERA}, REQUEST_CAMERA_PERMISSION);
        }
    }

    private void startCameraThread() {
        if (cameraThread != null) return;
        cameraThread = new HandlerThread("ClavigerQrCamera");
        cameraThread.start();
        cameraHandler = new Handler(cameraThread.getLooper());
    }

    private void stopCameraThread() {
        if (cameraThread == null) return;
        cameraThread.quitSafely();
        try {
            cameraThread.join(500);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
        cameraThread = null;
        cameraHandler = null;
    }

    private void openRearCamera() {
        if (cameraDevice != null || cameraHandler == null) return;
        CameraManager manager = (CameraManager) getSystemService(CAMERA_SERVICE);
        if (manager == null) {
            statusText.setText("Camera unavailable. Use 'Import QR image'.");
            return;
        }
        try {
            String cameraId = findRearCamera(manager);
            if (cameraId == null) {
                statusText.setText("No rear camera found. Use 'Import QR image'.");
                return;
            }
            imageReader = ImageReader.newInstance(640, 480, ImageFormat.YUV_420_888, 2);
            imageReader.setOnImageAvailableListener(this::onCameraFrame, cameraHandler);
            manager.openCamera(cameraId, new CameraDevice.StateCallback() {
                @Override
                public void onOpened(CameraDevice camera) {
                    cameraDevice = camera;
                    startPreviewSession();
                }
                @Override
                public void onDisconnected(CameraDevice camera) {
                    closeCamera();
                }
                @Override
                public void onError(CameraDevice camera, int error) {
                    closeCamera();
                    runOnUiThread(() -> statusText.setText("Camera error. Use 'Import QR image'."));
                }
            }, cameraHandler);
        } catch (CameraAccessException | SecurityException e) {
            statusText.setText("Unable to open camera. Use 'Import QR image'.");
        }
    }

    private String findRearCamera(CameraManager manager) throws CameraAccessException {
        for (String id : manager.getCameraIdList()) {
            Integer facing = manager.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING);
            if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) return id;
        }
        String[] all = manager.getCameraIdList();
        return all.length > 0 ? all[0] : null;
    }

    private void startPreviewSession() {
        if (cameraDevice == null || !previewView.isAvailable() || imageReader == null) return;
        try {
            SurfaceTexture texture = previewView.getSurfaceTexture();
            texture.setDefaultBufferSize(640, 480);
            Surface previewSurface = new Surface(texture);
            Surface readerSurface = imageReader.getSurface();
            CaptureRequest.Builder builder = cameraDevice.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
            builder.addTarget(previewSurface);
            builder.addTarget(readerSurface);
            builder.set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE);
            cameraDevice.createCaptureSession(Arrays.asList(previewSurface, readerSurface),
                    new CameraCaptureSession.StateCallback() {
                        @Override
                        public void onConfigured(CameraCaptureSession session) {
                            if (cameraDevice == null) return;
                            captureSession = session;
                            try {
                                session.setRepeatingRequest(builder.build(), null, cameraHandler);
                            } catch (CameraAccessException ignored) {}
                        }
                        @Override public void onConfigureFailed(CameraCaptureSession session) {}
                    }, cameraHandler);
        } catch (CameraAccessException ignored) {}
    }

    private void onCameraFrame(ImageReader reader) {
        Image image = reader.acquireLatestImage();
        if (image == null) return;
        try {
            if (delivered.get()) return;
            Image.Plane yPlane = image.getPlanes()[0];
            ByteBuffer buffer = yPlane.getBuffer();
            int width = image.getWidth();
            int height = image.getHeight();
            int start = buffer.position();
            byte[] yBytes = new byte[width * height];
            for (int row = 0; row < height; row++) {
                buffer.position(start + row * yPlane.getRowStride());
                buffer.get(yBytes, row * width, width);
            }
            String decoded = decodeZxingYuv(yBytes, width, height);
            if (decoded != null) handleDecodedText(decoded);
        } finally {
            image.close();
        }
    }

    private void decodeFromImageUri(Uri uri) {
        try {
            BitmapFactory.Options options = new BitmapFactory.Options();
            options.inJustDecodeBounds = true;
            try (InputStream stream = getContentResolver().openInputStream(uri)) {
                BitmapFactory.decodeStream(stream, null, options);
            }
            if (options.outWidth <= 0 || options.outHeight <= 0) {
                statusText.setText("Unsupported image format.");
                return;
            }
            options.inSampleSize = 1;
            while (Math.max(options.outWidth, options.outHeight) > 2048L * options.inSampleSize) {
                options.inSampleSize *= 2;
            }
            options.inJustDecodeBounds = false;
            Bitmap bitmap;
            try (InputStream stream = getContentResolver().openInputStream(uri)) {
                bitmap = BitmapFactory.decodeStream(stream, null, options);
            }
            if (bitmap == null) {
                statusText.setText("Unsupported image format.");
                return;
            }
            int w = bitmap.getWidth();
            int h = bitmap.getHeight();
            int[] pixels = new int[w * h];
            bitmap.getPixels(pixels, 0, w, 0, 0, w, h);
            bitmap.recycle();
            String decoded = decodeZxingRgb(pixels, w, h);
            if (decoded != null) {
                handleDecodedText(decoded);
            } else {
                statusText.setText("No valid authenticator QR code found in image.");
            }
        } catch (Exception e) {
            statusText.setText("Could not decode image.");
        }
    }

    private void handleDecodedText(String text) {
        OtpAuthParser.Payload payload = OtpAuthParser.parse(text);
        if (payload == null) return;
        if (delivered.compareAndSet(false, true)) {
            runOnUiThread(() -> {
                Intent result = new Intent();
                result.putExtra(EXTRA_OTP_URI, payload.rawValue);
                setResult(RESULT_OK, result);
                finish();
            });
        }
    }

    private void closeCamera() {
        if (captureSession != null) {
            captureSession.close();
            captureSession = null;
        }
        if (cameraDevice != null) {
            cameraDevice.close();
            cameraDevice = null;
        }
        if (imageReader != null) {
            imageReader.close();
            imageReader = null;
        }
    }

    /**
     * Decodes a YUV luminance plane using vendored com.google.zxing:core (zero GMS).
     */
    private static String decodeZxingYuv(byte[] yData, int width, int height) {
        try {
            Class<?> sourceClass = Class.forName("com.google.zxing.PlanarYUVLuminanceSource");
            Constructor<?> ctor = sourceClass.getConstructor(
                    byte[].class, int.class, int.class, int.class, int.class, int.class, int.class, boolean.class);
            Object source = ctor.newInstance(yData, width, height, 0, 0, width, height, false);
            return decodeWithZxingSource(source);
        } catch (Throwable ignored) {
            return null;
        }
    }

    /**
     * Decodes an ARGB pixel array using vendored com.google.zxing:core (zero GMS).
     */
    private static String decodeZxingRgb(int[] pixels, int width, int height) {
        try {
            Class<?> sourceClass = Class.forName("com.google.zxing.RGBLuminanceSource");
            Constructor<?> ctor = sourceClass.getConstructor(int.class, int.class, int[].class);
            Object source = ctor.newInstance(width, height, pixels);
            return decodeWithZxingSource(source);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String decodeWithZxingSource(Object luminanceSource) throws Exception {
        Class<?> luminanceClass = Class.forName("com.google.zxing.LuminanceSource");
        Class<?> binarizerClass = Class.forName("com.google.zxing.common.HybridBinarizer");
        Class<?> binaryBitmapClass = Class.forName("com.google.zxing.BinaryBitmap");
        Class<?> readerClass = Class.forName("com.google.zxing.MultiFormatReader");

        Object binarizer = binarizerClass.getConstructor(luminanceClass).newInstance(luminanceSource);
        Object bitmap = binaryBitmapClass.getConstructor(Class.forName("com.google.zxing.Binarizer")).newInstance(binarizer);
        Object reader = readerClass.getDeclaredConstructor().newInstance();
        Method decode = readerClass.getMethod("decode", binaryBitmapClass);
        Object result = decode.invoke(reader, bitmap);
        if (result == null) return null;
        return (String) result.getClass().getMethod("getText").invoke(result);
    }
}

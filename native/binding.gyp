{
  "targets": [
    {
      "target_name": "addon",
      "sources": [
        "addon.cpp",
        "rules/helpers.cpp",
        "rules/shell-words.cpp",
        "rules/shell-composition.cpp",
        "rules/process-control.cpp",
        "rules/file-destruction.cpp",
        "rules/package-manager.cpp",
        "rules/sensitive-paths.cpp",
        "rules/self-disabling.cpp"
      ],
      "include_dirs": ["<!@(node -p \"require('node-addon-api').include\")"],
      "dependencies": ["<!(node -p \"require('node-addon-api').gyp\")"],
      "cflags!": ["-fno-exceptions"],
      "cflags_cc!": ["-fno-exceptions"],
      "defines": ["NAPI_DISABLE_CPP_EXCEPTIONS"],
      "cflags_cc": ["-std=c++17"],
      "conditions": [
        ["OS=='mac'", {
          "xcode_settings": {
            "CLANG_CXX_LANGUAGE_STANDARD": "c++17",
            "CLANG_CXX_LIBRARY": "libc++",
            "GCC_ENABLE_CPP_EXCEPTIONS": "YES",
            "MACOSX_DEPLOYMENT_TARGET": "10.15"
          }
        }]
      ]
    }
  ]
}

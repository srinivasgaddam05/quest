// Flutter 3.50 still ships Material through this SDK compatibility library.
// ignore_for_file: deprecated_member_use

import 'package:flutter/material.dart';

import '../config.dart';
import '../state/app_state.dart';

enum _AuthMode { signIn, createAccount }

class LoginScreen extends StatefulWidget {
  const LoginScreen({super.key, required this.app});
  final AppState app;

  @override
  State<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends State<LoginScreen> {
  late final TextEditingController _server = TextEditingController(
    text: widget.app.serverUrl,
  );
  final TextEditingController _user = TextEditingController();
  final TextEditingController _pass = TextEditingController();
  final TextEditingController _confirmPass = TextEditingController();
  final _formKey = GlobalKey<FormState>();
  _AuthMode _mode = _AuthMode.signIn;
  bool _showPassword = false;
  String? _validationError;

  bool get _registering => _mode == _AuthMode.createAccount;

  @override
  void dispose() {
    _server.dispose();
    _user.dispose();
    _pass.dispose();
    _confirmPass.dispose();
    super.dispose();
  }

  void _switchMode(_AuthMode mode) {
    if (_mode == mode || widget.app.busy) return;
    setState(() {
      _mode = mode;
      _validationError = null;
    });
    widget.app.clearError();
  }

  Future<void> _submit() async {
    FocusManager.instance.primaryFocus?.unfocus();
    if (!_formKey.currentState!.validate()) return;
    if (_registering && _pass.text != _confirmPass.text) {
      setState(() => _validationError = 'The passwords do not match.');
      return;
    }
    setState(() => _validationError = null);
    await widget.app.authenticate(
      register: _registering,
      server: _server.text,
      username: _user.text,
      password: _pass.text,
    );
  }

  String? _validateUsername(String? value) {
    final username = value?.trim() ?? '';
    if (username.isEmpty) return 'Enter your username.';
    if (_registering && !RegExp(r'^[a-zA-Z0-9_]{3,32}$').hasMatch(username)) {
      return 'Use 3–32 letters, numbers, or underscores.';
    }
    return null;
  }

  String? _validatePassword(String? value) {
    if (value == null || value.isEmpty) return 'Enter your password.';
    if (_registering && value.length < 8) {
      return 'Use at least 8 characters.';
    }
    return null;
  }

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final title = _registering ? 'Create your account' : 'Welcome back';

    return Scaffold(
      body: DecoratedBox(
        decoration: BoxDecoration(
          gradient: LinearGradient(
            begin: Alignment.topLeft,
            end: Alignment.bottomRight,
            colors: [
              const Color(0xFFF4F6FF),
              colors.surface,
              const Color(0xFFEEF1FF),
            ],
          ),
        ),
        child: SafeArea(
          child: Center(
            child: SingleChildScrollView(
              padding: const EdgeInsets.symmetric(horizontal: 22, vertical: 36),
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 460),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Container(
                      width: 58,
                      height: 58,
                      decoration: BoxDecoration(
                        color: colors.primary,
                        borderRadius: BorderRadius.circular(18),
                        boxShadow: [
                          BoxShadow(
                            color: colors.primary.withValues(alpha: 0.22),
                            blurRadius: 22,
                            offset: const Offset(0, 9),
                          ),
                        ],
                      ),
                      child: const Icon(
                        Icons.shield_moon_rounded,
                        color: Colors.white,
                        size: 31,
                      ),
                    ),
                    const SizedBox(height: 14),
                    Text(
                      'Quest',
                      style: Theme.of(context).textTheme.headlineMedium
                          ?.copyWith(
                            fontWeight: FontWeight.w800,
                            letterSpacing: -0.8,
                            color: const Color(0xFF20263A),
                          ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      kProfile == 'default'
                          ? 'Private, end-to-end encrypted messaging'
                          : 'Local app profile: $kProfile  ·  Private messaging',
                      textAlign: TextAlign.center,
                      style: Theme.of(context).textTheme.bodyMedium
                          ?.copyWith(color: const Color(0xFF68708A)),
                    ),
                    const SizedBox(height: 28),
                    Card(
                      elevation: 0,
                      color: Colors.white.withValues(alpha: 0.94),
                      shape: RoundedRectangleBorder(
                        side: const BorderSide(color: Color(0xFFE5E8F1)),
                        borderRadius: BorderRadius.circular(24),
                      ),
                      child: Padding(
                        padding: const EdgeInsets.all(26),
                        child: ListenableBuilder(
                          listenable: widget.app,
                          builder: (context, _) => Form(
                            key: _formKey,
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.stretch,
                              children: [
                                Text(
                                  title,
                                  style: Theme.of(context).textTheme.titleLarge
                                      ?.copyWith(
                                        fontWeight: FontWeight.w700,
                                        color: const Color(0xFF252B40),
                                      ),
                                ),
                                const SizedBox(height: 6),
                                Text(
                                  _registering
                                      ? 'Create a new account to start secure conversations.'
                                      : 'Sign in with the username and password you registered.',
                                  style: Theme.of(context).textTheme.bodyMedium
                                      ?.copyWith(
                                        color: const Color(0xFF70778E),
                                      ),
                                ),
                                const SizedBox(height: 22),
                                TextFormField(
                                  controller: _server,
                                  keyboardType: TextInputType.url,
                                  textInputAction: TextInputAction.next,
                                  decoration: const InputDecoration(
                                    labelText: 'Backend server address',
                                    hintText: 'http://localhost:8080',
                                    prefixIcon: Icon(Icons.dns_outlined),
                                    helperText: 'Use the address where your Quest backend is running.',
                                  ),
                                  validator: (value) {
                                    final uri = Uri.tryParse(
                                      value?.trim() ?? '',
                                    );
                                    if (uri == null ||
                                        !uri.hasAuthority ||
                                        !{
                                          'http',
                                          'https',
                                        }.contains(uri.scheme)) {
                                      return 'Enter a valid http:// or https:// address.';
                                    }
                                    return null;
                                  },
                                ),
                                const SizedBox(height: 15),
                                TextFormField(
                                  controller: _user,
                                  autocorrect: false,
                                  textInputAction: TextInputAction.next,
                                  decoration: InputDecoration(
                                    labelText: 'Username',
                                    prefixIcon: Icon(
                                      Icons.person_outline_rounded,
                                    ),
                                    helperText: _registering
                                        ? 'Choose 3–32 letters, numbers, or underscores.'
                                        : 'Enter the username you used when creating your account.',
                                  ),
                                  validator: _validateUsername,
                                ),
                                const SizedBox(height: 15),
                                TextFormField(
                                  controller: _pass,
                                  onChanged: (_) {
                                    if (_validationError != null) {
                                      setState(() => _validationError = null);
                                    }
                                  },
                                  obscureText: !_showPassword,
                                  autocorrect: false,
                                  enableSuggestions: false,
                                  textInputAction: _registering
                                      ? TextInputAction.next
                                      : TextInputAction.done,
                                  onFieldSubmitted: (_) {
                                    if (!_registering && !widget.app.busy) {
                                      _submit();
                                    }
                                  },
                                  decoration: InputDecoration(
                                    labelText: 'Password',
                                    prefixIcon: const Icon(
                                      Icons.lock_outline_rounded,
                                    ),
                                    helperText: _registering
                                        ? 'Use at least 8 characters.'
                                        : 'Enter the password for this account.',
                                    suffixIcon: IconButton(
                                      tooltip: _showPassword
                                          ? 'Hide password'
                                          : 'Show password',
                                      onPressed: () => setState(
                                        () => _showPassword = !_showPassword,
                                      ),
                                      icon: Icon(
                                        _showPassword
                                            ? Icons.visibility_off_outlined
                                            : Icons.visibility_outlined,
                                      ),
                                    ),
                                  ),
                                  validator: _validatePassword,
                                ),
                                if (_registering) ...[
                                  const SizedBox(height: 15),
                                  TextFormField(
                                    controller: _confirmPass,
                                    onChanged: (_) {
                                      if (_validationError != null) {
                                        setState(() => _validationError = null);
                                      }
                                    },
                                    obscureText: !_showPassword,
                                    autocorrect: false,
                                    enableSuggestions: false,
                                    textInputAction: TextInputAction.done,
                                    onFieldSubmitted: (_) {
                                      if (!widget.app.busy) _submit();
                                    },
                                    decoration: const InputDecoration(
                                      labelText: 'Confirm password',
                                      prefixIcon: Icon(
                                        Icons.lock_reset_rounded,
                                      ),
                                      helperText:
                                          'Re-enter your password exactly.',
                                    ),
                                    validator: (value) =>
                                        value == null || value.isEmpty
                                        ? 'Re-enter your password.'
                                        : null,
                                  ),
                                ],
                                if (_validationError != null ||
                                    widget.app.error != null) ...[
                                  const SizedBox(height: 16),
                                  _ErrorPanel(
                                    message:
                                        _validationError ?? widget.app.error!,
                                  ),
                                ],
                                const SizedBox(height: 22),
                                if (widget.app.busy)
                                  const Center(
                                    child: Padding(
                                      padding: EdgeInsets.all(10),
                                      child: CircularProgressIndicator(),
                                    ),
                                  )
                                else
                                  SizedBox(
                                    height: 52,
                                    child: FilledButton.icon(
                                      key: ValueKey(
                                        _registering
                                            ? 'register-submit'
                                            : 'login-submit',
                                      ),
                                      onPressed: _submit,
                                      icon: Icon(
                                        _registering
                                            ? Icons.person_add_alt_1_rounded
                                            : Icons.login_rounded,
                                      ),
                                      label: Text(
                                        _registering
                                            ? 'Create account'
                                            : 'Sign in',
                                      ),
                                    ),
                                  ),
                                const SizedBox(height: 14),
                                Row(
                                  mainAxisAlignment: MainAxisAlignment.center,
                                  children: [
                                    Flexible(
                                      child: Text(
                                        _registering
                                            ? 'Already have an account?'
                                            : 'New to Quest?',
                                        style: const TextStyle(
                                          color: Color(0xFF68708A),
                                        ),
                                      ),
                                    ),
                                    TextButton(
                                      onPressed: () => _switchMode(
                                        _registering
                                            ? _AuthMode.signIn
                                            : _AuthMode.createAccount,
                                      ),
                                      child: Text(
                                        _registering
                                            ? 'Sign in'
                                            : 'Create account',
                                      ),
                                    ),
                                  ],
                                ),
                              ],
                            ),
                          ),
                        ),
                      ),
                    ),
                    const SizedBox(height: 16),
                    const Row(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        Icon(
                          Icons.lock_rounded,
                          size: 14,
                          color: Color(0xFF7D849A),
                        ),
                        SizedBox(width: 6),
                        Expanded(
                          child: Text(
                            'Your messages are protected with end-to-end encryption',
                            textAlign: TextAlign.center,
                            style: TextStyle(
                              fontSize: 12,
                              color: Color(0xFF7D849A),
                            ),
                          ),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _ErrorPanel extends StatelessWidget {
  const _ErrorPanel({required this.message});
  final String message;

  @override
  Widget build(BuildContext context) {
    final color = Theme.of(context).colorScheme.error;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 13, vertical: 12),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.07),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: color.withValues(alpha: 0.2)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.error_outline_rounded, color: color, size: 19),
          const SizedBox(width: 9),
          Expanded(
            child: Text(message, style: TextStyle(color: color)),
          ),
        ],
      ),
    );
  }
}

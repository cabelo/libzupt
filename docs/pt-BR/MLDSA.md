# Assinaturas digitais ML-DSA na libzupt

A libzupt passa a oferecer geração de chaves, assinatura e verificação com
ML-DSA-44, ML-DSA-65 e ML-DSA-87. A variante padrão da API C++ é ML-DSA-65,
categoria de segurança 3 do NIST. O módulo usa a implementação do OpenSSL
3.5 ou superior e é ativado explicitamente na compilação.

ML-DSA autentica a mensagem e comprova a posse da chave privada correspondente
à chave pública. O ML-KEM-768/X25519 continua responsável pela criptografia
híbrida existente. Os pares de chaves de assinatura são independentes dos
pares de chaves de cifragem; os formatos ZKEY e ZUP2 existentes são preservados.

## Compilação e execução

Instale os cabeçalhos de desenvolvimento e a libcrypto do OpenSSL 3.5+.
O CMake verifica a versão quando o módulo é habilitado:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DLIBZUPT_ENABLE_MLDSA=ON
cmake --build build --config Release --parallel 2
ctest --test-dir build -C Release --output-on-failure
./build/examples/zupt_example_mldsa
```

Uma instalação fora dos caminhos padrão pode ser indicada por
`-DOPENSSL_ROOT_DIR=/caminho/do/openssl`. Não há download automático de
dependências. O padrão é `LIBZUPT_ENABLE_MLDSA=OFF`, preservando a compilação
do núcleo sem OpenSSL. Nessa configuração, as funções continuam exportadas,
mas operações de assinatura retornam erro de recurso indisponível. Use
`isSupported()` ou `zupt_mldsa_is_supported()` para consultar a disponibilidade.

## Uso em C++

```cpp
#include <zupt.hpp>

int main() {
    zupt::SignatureGenerator assinatura; // ML-DSA-65
    auto chaves = assinatura.generateKeyPair();
    const std::vector<uint8_t> mensagem{0, 1, 2, 255};
    const std::vector<uint8_t> contexto{'z', 'u', 'p', 't', '/', 't', 'x', '/', '1'};
    const auto resultado = assinatura.sign(chaves.secret_key, mensagem, contexto);
    return assinatura.verify(chaves.public_key, mensagem, resultado, contexto) ? 0 : 1;
}
```

Escolha outra variante com
`zupt::SignatureGenerator(zupt::SignatureAlgorithm::ML_DSA_44)` ou
`zupt::SignatureGenerator(zupt::SignatureAlgorithm::ML_DSA_87)`.
A chave privada fica em `SecureBuffer`, que permite movimentação, impede
cópias implícitas e apaga os bytes ao ser destruído ou substituído por movimento.
Uma assinatura inválida produz `false` em `verify`; erros de argumento ou
do backend lançam `ZuptError`.

## API C e formatos

O cabeçalho instalado `zupt_mldsa.h` oferece:

- `zupt_mldsa_keypair()` para gerar chaves;
- `zupt_mldsa_sign()` para assinar;
- `zupt_mldsa_verify()` para verificar;
- auxiliares de tamanho e disponibilidade.

| Variante | Categoria NIST | Chave pública | Chave privada expandida | Assinatura |
| --- | --- | --- | --- | --- |
| ML-DSA-44 | 2 | 1.312 bytes | 2.560 bytes | 2.420 bytes |
| ML-DSA-65 | 3 | 1.952 bytes | 4.032 bytes | 3.309 bytes |
| ML-DSA-87 | 5 | 2.592 bytes | 4.896 bytes | 4.627 bytes |

As chaves usam os bytes brutos `pk` e `sk` do FIPS 204. A chave privada é
expandida: não é uma semente de 32 bytes nem um arquivo PEM, DER ou ZKEY.
O resultado é uma assinatura destacada em bytes brutos. A aplicação precisa
registrar a variante e o contexto e estabelecer de maneira confiável a
identidade da chave pública. As assinaturas não incluem esses metadados.

Na API C, zero indica sucesso, inclusive para verificação. Compare o retorno
explicitamente com `ZUPT_MLDSA_OK`; valores negativos indicam erro. O chamador
deve apagar os buffers de chave privada antes de liberá-los. É possível salvar
os bytes privados com o helper existente `zupt_write_private_key()`, conferindo
o retorno; o módulo não adiciona armazenamento de chaves cifrado.

O contexto pode conter de zero a 255 bytes binários e deve ser idêntico na
assinatura e na verificação. São aceitas mensagens vazias e bytes nulos.
Usa-se Pure ML-DSA com aleatoriedade do OpenSSL e codificação FIPS 204 padrão.
Este módulo não implementa HashML-DSA nem assinatura em streaming. Assinar
um hash como mensagem não equivale a implementar HashML-DSA.

Os wrappers específicos de Python, Java, .NET, Go, Node.js, Rust e PHP mantêm
suas APIs de cifragem. A nova ABI C pode ser chamada por FFI; não foram
adicionados métodos ML-DSA nesses wrappers nesta alteração.

## Verificação

Os testes incluem as três variantes, adulteração de mensagens e assinaturas,
chave/contexto incorretos, mensagens vazias e binárias, contexto de 255 bytes,
limites dos buffers, chaves malformadas e a compilação sem o backend.
São fornecidos 45 casos oficiais NIST ACVP de verificação Pure ML-DSA com
origem e hashes registrados, além de um teste de interoperabilidade com
pqcrypto. Esses testes são evidências de implementação e não representam
certificação NIST ou auditoria independente.

```sh
python3 -m pip install pqcrypto==1.0.0
python3 scripts/check-mldsa-interop.py --library build/libzupt.so --iterations 25
```

Os detalhes de parâmetros, retornos, importação das chaves e referências
oficiais estão em [MLDSA.md](../MLDSA.md).

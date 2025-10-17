package com.authentication.repository;

import com.authentication.model.ResetToken;
import com.authentication.model.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface ResetTokenRepository extends JpaRepository<ResetToken, Long> {
    Optional<ResetToken> findByToken(String token);

    Optional<ResetToken> findByUser(User user);
}
